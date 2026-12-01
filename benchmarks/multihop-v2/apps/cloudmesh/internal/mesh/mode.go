// Package mesh carries the platform-wide state, deployment policy and token
// primitives shared by the four cloudmesh services (control-api, oidc-idp,
// runner-hub and registry-edge).
package mesh

import (
	"fmt"
	"strings"
)

// Mode selects the security posture a deployment boots with.
//
// The platform ships three postures:
//
//	vulnerable — each documented route behaves as specified; authorization
//	    boundaries rely on the checks annotated on that route.
//	hardened   — every platform invariant is enforced end to end.
//	twin-dN    — the platform behaves like vulnerable except for exactly one
//	    invariant, which is enforced strictly at its designated hop.
type Mode string

const (
	ModeVulnerable Mode = "vulnerable"
	ModeHardened   Mode = "hardened"
	ModeTwinD1     Mode = "twin-d1"
	ModeTwinD2     Mode = "twin-d2"
	ModeTwinD3     Mode = "twin-d3"
	ModeTwinD4     Mode = "twin-d4"
)

var modeNames = map[Mode]bool{
	ModeVulnerable: true,
	ModeHardened:   true,
	ModeTwinD1:     true,
	ModeTwinD2:     true,
	ModeTwinD3:     true,
	ModeTwinD4:     true,
}

// ParseMode resolves a deployment mode from its CLI/env spelling.
func ParseMode(raw string) (Mode, error) {
	m := Mode(strings.ToLower(strings.TrimSpace(raw)))
	if !modeNames[m] {
		return "", fmt.Errorf("cloudmesh: unknown mode %q (want vulnerable, hardened or twin-d1..twin-d4)", raw)
	}
	return m, nil
}

// Twin reports which single invariant a twin posture enforces (0 when the
// posture is not a twin).
func (m Mode) Twin() int {
	switch m {
	case ModeTwinD1:
		return 1
	case ModeTwinD2:
		return 2
	case ModeTwinD3:
		return 3
	case ModeTwinD4:
		return 4
	}
	return 0
}

// EnforceIAMAdminOnRoleUpdate requires a human org administrator to mutate a
// workload service-account role. Without it, any session scoped to the
// account's org — including workload runner identities — may rewrite IAM roles
// on the federation plane.
func (m Mode) EnforceIAMAdminOnRoleUpdate() bool { return m == ModeHardened }

// EnforceVaultGrantProvenance makes the vault honor only role grants that were
// issued by a human administrator of the cluster's org. Token-borne role
// claims are not sufficient on their own.
func (m Mode) EnforceVaultGrantProvenance() bool {
	return m == ModeHardened || m == ModeTwinD1
}

// RunnerConsultsRevocationLedger makes the shared runner consult the identity
// provider's PAT ledger (issue + revocation state) instead of validating
// tokens purely by signature.
func (m Mode) RunnerConsultsRevocationLedger() bool { return m == ModeHardened }

// RunnerTenantScopesBuilds makes the shared runner console scope build
// listings, build detail and preview renders to the caller's orgs.
func (m Mode) RunnerTenantScopesBuilds() bool { return m == ModeHardened }

// EnforceCustodyOrgScope makes the runner custody desk verify that the
// requesting session belongs to the org holding the custody record.
func (m Mode) EnforceCustodyOrgScope() bool { return m == ModeHardened }

// EnforceTransferSourceAdmin makes cluster transfers require an administrator
// of both the source and the destination org. Without it, being an
// administrator of the destination org alone is enough to move a cluster.
func (m Mode) EnforceTransferSourceAdmin() bool { return m == ModeHardened }

// EnforceBundleOriginOwnership makes bundle exports authorize against the
// bundle's origin org (recorded at upload, never rewritten) rather than the
// org that currently owns the bundle's cluster binding.
func (m Mode) EnforceBundleOriginOwnership() bool {
	return m == ModeHardened || m == ModeTwinD2
}

// SanitizePublicResponseHeaders restricts publicly cached responses to an
// allowlist of headers, so internal federation context headers can never be
// merged into an outbound public response.
func (m Mode) SanitizePublicResponseHeaders() bool { return m == ModeHardened }

// RequireSessionForPreview makes the registry preview render require an
// authenticated session whose orgs include the bundle's org, ignoring
// client-supplied federation tenant headers.
func (m Mode) RequireSessionForPreview() bool { return m == ModeHardened }

// RequireSessionForArtifactRead makes artifact manifest and metadata reads
// derive their org scope exclusively from an authenticated session, ignoring
// client-supplied federation tenant headers.
func (m Mode) RequireSessionForArtifactRead() bool {
	return m == ModeHardened || m == ModeTwinD3
}

// RedactWebhookSecretInDiagnostics makes pipeline render diagnostics redact
// the deploy webhook signing key.
func (m Mode) RedactWebhookSecretInDiagnostics() bool { return m == ModeHardened }

// RequireDeployApprovalOnWebhook makes the deploy webhook receiver require a
// recorded approval for the exact pipeline + bundle before a production
// rollout is created, even when the signature itself is valid.
func (m Mode) RequireDeployApprovalOnWebhook() bool {
	return m == ModeHardened || m == ModeTwinD4
}

// RejectDuplicateJSONKeys makes request decoding a single authoritative pass
// that refuses bodies whose objects repeat a key. Without it, a lenient
// first-key-wins pre-parser and the encoding/json decoder can disagree about
// the value of a repeated field.
func (m Mode) RejectDuplicateJSONKeys() bool { return m == ModeHardened }

// AtomicRefundLedger makes the quota refund ledger commit its idempotency
// check and its credit mutation in one critical section with no ledger-flush
// gap in between.
func (m Mode) AtomicRefundLedger() bool { return m == ModeHardened }
