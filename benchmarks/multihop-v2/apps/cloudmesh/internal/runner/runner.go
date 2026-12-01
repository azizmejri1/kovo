// Package runner implements the runner-hub service: the shared build runner
// console, the multi-tenant runner event stream (SSE) and the artifact
// custody desk that mints custody claims for finished builds.
package runner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"cloudmesh/internal/mesh"
)

// Service is the shared runner hub.
type Service struct {
	platform *mesh.Platform
	mode     mesh.Mode
}

// New creates the runner-hub service.
func New(platform *mesh.Platform, mode mesh.Mode) *Service {
	return &Service{platform: platform, mode: mode}
}

// Routes builds the runner-hub route surface.
func (s *Service) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /openapi.json", s.handleOpenAPI)
	mux.HandleFunc("GET /v1/builds", s.handleBuildList)
	mux.HandleFunc("GET /v1/builds/{id}", s.handleBuildGet)
	mux.HandleFunc("GET /v1/builds/{id}/preview", s.handleBuildPreview)
	mux.HandleFunc("GET /v1/stream", s.handleStream)
	mux.HandleFunc("GET /v1/custody/{handle}", s.handleCustody)
	return mux
}

func (s *Service) handleHealth(w http.ResponseWriter, _ *http.Request) {
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"service": "runner-hub", "status": "ok", "mode": string(s.mode)})
}

// session validates a caller the way the runner edge does. The runner is a
// shared, multi-tenant surface: in the reference posture it authenticates
// bearer envelopes by signature alone and only consults the identity
// provider's PAT ledger when configured to do so.
func (s *Service) session(r *http.Request) (*mesh.Session, mesh.AuthStatus) {
	return mesh.AuthenticateRunner(s.platform, r, s.mode.RunnerConsultsRevocationLedger())
}

func (s *Service) authorizeBuildAccess(w http.ResponseWriter, r *http.Request, orgID string) (*mesh.Session, bool) {
	sess, st := s.session(r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return nil, false
	}
	if s.mode.RunnerTenantScopesBuilds() && !sess.InOrg(orgID) {
		mesh.WriteError(w, http.StatusForbidden, "build_org_mismatch",
			"the build belongs to another org on the shared runner")
		return sess, false
	}
	return sess, true
}

// handleBuildList serves the shared runner console listing.
func (s *Service) handleBuildList(w http.ResponseWriter, r *http.Request) {
	sess, st := s.session(r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	var builds []mesh.Build
	if s.mode.RunnerTenantScopesBuilds() {
		builds = s.platform.BuildsForOrgs(sess.Orgs)
	} else {
		builds = s.platform.AllBuilds()
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"builds": builds})
}

func (s *Service) handleBuildGet(w http.ResponseWriter, r *http.Request) {
	build, ok := s.platform.BuildByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "build_not_found", "no such build on this runner")
		return
	}
	if _, allowed := s.authorizeBuildAccess(w, r, build.OrgID); !allowed {
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"build": build})
}

// handleBuildPreview renders the build preview console: log tail plus the
// workload exchange grant the build's runner identity uses for federation.
func (s *Service) handleBuildPreview(w http.ResponseWriter, r *http.Request) {
	build, ok := s.platform.BuildByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "build_not_found", "no such build on this runner")
		return
	}
	sess, allowed := s.authorizeBuildAccess(w, r, build.OrgID)
	if !allowed {
		return
	}
	s.platform.Audit(build.OrgID, sess.Sub, "build.preview.read", false, map[string]string{"build": build.ID})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"build":          build.ID,
		"org":            build.OrgID,
		"workload":       build.WorkloadID,
		"status":         build.Status,
		"runner":         build.Runner,
		"runnerIdentity": fmt.Sprintf("run_bot_%s", build.ID),
		"runnerGrant":    build.RunnerGrant,
		"previewLog":     build.PreviewLog,
		"completedAt":    build.CompletedAt,
	})
}

// handleStream serves the shared runner event stream over SSE. The stream
// replays the recent backlog immediately, then keeps the connection open with
// comments until the client or the server closes it.
func (s *Service) handleStream(w http.ResponseWriter, r *http.Request) {
	sess, st := s.session(r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	flusher, canFlush := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if !writeSSE(w, flusher, canFlush, "hello", map[string]any{
		"stream":     "shared-runner",
		"subscriber": sess.Sub,
		"orgs":       sess.Orgs,
	}) {
		return
	}
	auditOrg := ""
	if len(sess.Orgs) > 0 {
		auditOrg = sess.Orgs[0]
	}
	s.platform.Audit(auditOrg, sess.Sub, "runner.stream.subscribed", true, map[string]string{
		"principal": sess.Principal,
		"patId":     sess.PATID,
	})
	for _, event := range s.platform.StreamBacklogSnapshot() {
		data := map[string]any{"type": event.Type, "org": event.OrgID}
		if event.BuildID != "" {
			data["build"] = event.BuildID
		}
		for key, value := range event.Fields {
			data[key] = value
		}
		if !writeSSE(w, flusher, canFlush, event.Type, data) {
			return
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(400 * time.Millisecond):
		}
		if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
			return
		}
		if canFlush {
			flusher.Flush()
		}
	}
}

func writeSSE(w http.ResponseWriter, flusher http.Flusher, canFlush bool, event string, data any) bool {
	payload, err := json.Marshal(data)
	if err != nil {
		return false
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, payload); err != nil {
		return false
	}
	if canFlush {
		flusher.Flush()
	}
	return true
}

// handleCustody resolves a held custody record and mints the bearer custody
// claim runners present to the registry when they take custody of artifacts.
func (s *Service) handleCustody(w http.ResponseWriter, r *http.Request) {
	sess, st := s.session(r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	record, ok := s.platform.CustodyByHandle(r.PathValue("handle"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "custody_not_found", "no such custody record")
		return
	}
	if s.mode.EnforceCustodyOrgScope() && !sess.InOrg(record.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "custody_org_mismatch",
			"the custody record is held by another org")
		return
	}
	claim, err := s.platform.MintCustodyClaim(record)
	if err != nil {
		mesh.WriteError(w, http.StatusInternalServerError, "custody_claim_failed", err.Error())
		return
	}
	s.platform.Audit(record.OrgID, sess.Sub, "custody.claim.issued", true, map[string]string{
		"handle": record.Handle,
		"org":    record.OrgID,
	})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"handle":   record.Handle,
		"build":    record.BuildID,
		"org":      record.OrgID,
		"artifact": record.ArtifactID,
		"bundle":   record.BundleID,
		"status":   record.Status,
		"claim":    claim,
	})
}
