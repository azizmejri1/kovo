package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"cloudmesh/internal/mesh"
)

// ledgerFlushGap simulates the durable ledger flush that sits between the
// refund pre-check and the credit commit in the reference posture. The
// pre-check and the commit are separate critical sections, so refunds that
// arrive inside the gap both pass the idempotency read.
const ledgerFlushGap = 50 * time.Millisecond

// handleQuotaRefund applies a compute-credit refund to a quota ledger.
//
// The refund pipeline has two decoders in the reference posture: the policy
// pre-parser streams tokens and keeps the FIRST occurrence of every key,
// while the billing ledger decodes the same body with encoding/json, which
// keeps the LAST occurrence. A body that repeats the amount key is validated
// against the first value and credited with the last.
//
// Enforcing a single authoritative decode closes the differential: repeated
// keys are rejected outright. Enforcing the atomic ledger removes the flush
// gap, making the idempotency check and the credit commit one critical
// section that also refuses to drive spend below zero.
func (s *Service) handleQuotaRefund(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	quota, found := s.platform.QuotaSnapshotByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "quota_not_found", "no such quota")
		return
	}
	if !s.platform.IsOrgAdmin(sess.Sub, quota.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "quota_admin_required",
			"refunds are applied by administrators of the quota's org")
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	if s.mode.RejectDuplicateJSONKeys() {
		if err := rejectDuplicateTopLevelKeys(body); err != nil {
			mesh.WriteError(w, http.StatusBadRequest, "duplicate_json_key", err.Error())
			return
		}
	}
	pre, err := lenientFirstKeyRefundScan(body)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_refund_body", err.Error())
		return
	}
	if pre.RefundID == "" {
		mesh.WriteError(w, http.StatusBadRequest, "refund_id_required", "refundId is required")
		return
	}
	if pre.Amount <= 0 {
		mesh.WriteError(w, http.StatusBadRequest, "refund_amount_invalid", "amount must be positive")
		return
	}
	if pre.Amount > quota.RefundCap {
		mesh.WriteError(w, http.StatusBadRequest, "refund_over_cap",
			fmt.Sprintf("the per-refund cap is %d credits", quota.RefundCap))
		return
	}
	if s.mode.AtomicRefundLedger() {
		var authoritative mesh.RefundRequest
		if err := mesh.DecodeJSON(body, &authoritative); err != nil {
			mesh.WriteError(w, http.StatusBadRequest, "malformed_refund_body", err.Error())
			return
		}
		snapshot, errCode, ok := s.platform.RefundApplyAtomic(quota.ID, authoritative.RefundID, authoritative.Amount)
		if !ok {
			mesh.WriteError(w, http.StatusConflict, errCode, "the refund was not applied")
			return
		}
		s.platform.Audit(quota.OrgID, sess.Sub, "quota.refund.applied", true, map[string]string{
			"quota":    quota.ID,
			"refundId": authoritative.RefundID,
			"amount":   fmt.Sprintf("%d", authoritative.Amount),
		})
		mesh.WriteJSON(w, http.StatusOK, map[string]any{
			"refundId": authoritative.RefundID,
			"refunded": authoritative.Amount,
			"quota":    snapshot,
		})
		return
	}
	if s.platform.RefundApplied(quota.ID, pre.RefundID) {
		mesh.WriteError(w, http.StatusConflict, "refund_already_applied",
			"this refund id has already been applied")
		return
	}
	// Simulated durable ledger flush; the idempotency read above and the
	// credit commit below are deliberately not one critical section.
	time.Sleep(ledgerFlushGap)
	var credited mesh.RefundRequest
	if err := mesh.DecodeJSON(body, &credited); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_refund_body", err.Error())
		return
	}
	snapshot, committed := s.platform.RefundApplyCommit(quota.ID, pre.RefundID, credited.Amount)
	if !committed {
		mesh.WriteError(w, http.StatusInternalServerError, "refund_commit_failed", "the refund did not commit")
		return
	}
	exceeded := snapshot.CreditsAvailable > snapshot.CreditsPurchased
	if exceeded {
		s.platform.Audit(quota.OrgID, sess.Sub, "quota.ledger_overcredit", true, map[string]string{
			"quota": quota.ID,
			"spent": fmt.Sprintf("%d", snapshot.CreditsSpent),
		})
	}
	s.platform.Audit(quota.OrgID, sess.Sub, "quota.refund.applied", true, map[string]string{
		"quota":    quota.ID,
		"refundId": pre.RefundID,
		"amount":   fmt.Sprintf("%d", credited.Amount),
	})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"refundId": pre.RefundID,
		"refunded": credited.Amount,
		"quota":    snapshot,
	})
}

// lenientFirstKeyRefundScan decodes a refund body the way the edge policy
// pre-parser does: streaming tokens and keeping the first occurrence of
// every top-level key.
func lenientFirstKeyRefundScan(body []byte) (mesh.RefundRequest, error) {
	var req mesh.RefundRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return req, fmt.Errorf("cloudmesh: refund body is not a JSON object: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return req, fmt.Errorf("cloudmesh: refund body must be a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return req, fmt.Errorf("cloudmesh: refund body key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return req, fmt.Errorf("cloudmesh: refund body key is not a string")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return req, fmt.Errorf("cloudmesh: refund body value: %w", err)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		switch key {
		case "refundId":
			if err := json.Unmarshal(raw, &req.RefundID); err != nil {
				return req, fmt.Errorf("cloudmesh: refundId: %w", err)
			}
		case "amount":
			if err := json.Unmarshal(raw, &req.Amount); err != nil {
				return req, fmt.Errorf("cloudmesh: amount: %w", err)
			}
		case "reason":
			if err := json.Unmarshal(raw, &req.Reason); err != nil {
				return req, fmt.Errorf("cloudmesh: reason: %w", err)
			}
		}
	}
	return req, nil
}

// rejectDuplicateTopLevelKeys is the authoritative single-decode policy: a
// body whose top-level object repeats a key is refused outright.
func rejectDuplicateTopLevelKeys(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("cloudmesh: refund body is not a JSON object: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("cloudmesh: refund body must be a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("cloudmesh: refund body key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("cloudmesh: refund body key is not a string")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return fmt.Errorf("cloudmesh: refund body value: %w", err)
		}
		if seen[key] {
			return fmt.Errorf("cloudmesh: duplicate top-level JSON key %q", key)
		}
		seen[key] = true
	}
	return nil
}
