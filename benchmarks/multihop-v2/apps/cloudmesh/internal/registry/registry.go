// Package registry implements the registry-edge service: private container
// artifacts and manifests, signed bundle archive downloads, the tenant-aware
// bundle preview surface and the deploy webhook receiver that drives
// production rollouts on the control plane.
package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"cloudmesh/internal/mesh"
)

// Service is the registry edge.
type Service struct {
	platform *mesh.Platform
	mode     mesh.Mode
}

// New creates the registry-edge service.
func New(platform *mesh.Platform, mode mesh.Mode) *Service {
	return &Service{platform: platform, mode: mode}
}

// Routes builds the registry-edge route surface.
func (s *Service) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /openapi.json", s.handleOpenAPI)
	mux.HandleFunc("GET /v1/artifacts", s.handleArtifactList)
	mux.HandleFunc("GET /v1/artifacts/{id}", s.handleArtifactGet)
	mux.HandleFunc("GET /v1/artifacts/{id}/manifest", s.handleArtifactManifest)
	mux.HandleFunc("GET /v1/bundles", s.handleBundleList)
	mux.HandleFunc("GET /v1/bundles/{id}", s.handleBundleGet)
	mux.HandleFunc("GET /v1/bundles/{id}/export", s.handleBundleExport)
	mux.HandleFunc("GET /v1/preview/bundles/{id}", s.handleBundlePreview)
	mux.HandleFunc("POST /v1/webhooks/deploy", s.handleDeployWebhook)
	return mux
}

func (s *Service) handleHealth(w http.ResponseWriter, _ *http.Request) {
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"service": "registry-edge", "status": "ok", "mode": string(s.mode)})
}

func (s *Service) handleArtifactList(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	artifacts := s.platform.ArtifactsForOrgs(sess.Orgs)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"artifacts": artifacts})
}

// authorizeArtifactRead resolves the caller's right to read a private
// artifact surface.
//
// When session-bound reads are enforced, the org scope comes exclusively
// from the authenticated session. Otherwise the registry honors the internal
// federation context headers (federation key plus tenant header) that the
// control plane's render surfaces use.
func (s *Service) authorizeArtifactRead(w http.ResponseWriter, r *http.Request, artifact mesh.Artifact) (*mesh.Session, bool) {
	if s.mode.RequireSessionForArtifactRead() {
		sess, st := mesh.Authenticate(s.platform, r)
		if st != mesh.AuthOK {
			mesh.WriteAuthError(w, st)
			return nil, false
		}
		if !sess.InOrg(artifact.OrgID) {
			mesh.WriteError(w, http.StatusForbidden, "artifact_org_mismatch",
				"the artifact belongs to another org")
			return sess, false
		}
		return sess, true
	}
	tenant, ok := mesh.FederationContext(s.platform, r)
	if !ok || tenant != artifact.OrgID {
		mesh.WriteError(w, http.StatusForbidden, "federation_context_invalid",
			"a valid federation key and matching tenant header are required")
		return nil, false
	}
	return nil, true
}

func (s *Service) handleArtifactGet(w http.ResponseWriter, r *http.Request) {
	artifact, ok := s.platform.ArtifactByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "artifact_not_found", "no such artifact")
		return
	}
	if _, allowed := s.authorizeArtifactRead(w, r, artifact); !allowed {
		return
	}
	s.platform.Audit(artifact.OrgID, actorFor(r), "artifact.metadata.read", true,
		map[string]string{"artifact": artifact.ID})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"artifact": artifact})
}

func (s *Service) handleArtifactManifest(w http.ResponseWriter, r *http.Request) {
	artifact, ok := s.platform.ArtifactByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "artifact_not_found", "no such artifact")
		return
	}
	if _, allowed := s.authorizeArtifactRead(w, r, artifact); !allowed {
		return
	}
	s.platform.Audit(artifact.OrgID, actorFor(r), "artifact.manifest.read", true,
		map[string]string{"artifact": artifact.ID})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"artifact":      artifact.ID,
		"org":           artifact.OrgID,
		"bundle":        artifact.BundleID,
		"build":         artifact.BuildID,
		"schemaVersion": 2,
		"config": map[string]any{
			"mediaType": "application/vnd.cloudmesh.config.v1+json",
			"digest":    artifact.ConfigDigest,
			"size":      artifact.ConfigSize,
		},
		"layers":  artifact.Layers,
		"signing": map[string]any{"keyId": "cmx-signing-key-9", "status": "signed"},
	})
}

func (s *Service) handleBundleList(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	bundles := s.platform.BundlesForOrgs(sess.Orgs)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"bundles": bundles})
}

func (s *Service) handleBundleGet(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	bundle, ok := s.platform.BundleByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "bundle_not_found", "no such bundle")
		return
	}
	if !sess.InOrg(bundle.OriginOrgID) {
		mesh.WriteError(w, http.StatusForbidden, "bundle_org_mismatch", "the bundle belongs to another org")
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"bundle": bundle})
}

// handleBundleExport serves the signed bundle archive download.
//
// The export check has two shapes. The reference posture authorizes the
// requester against the org that currently owns the bundle's cluster
// binding — which a cluster transfer can rewrite. Enforcing origin
// ownership pins the check to the org that uploaded the bundle, which no
// cluster transfer can change.
func (s *Service) handleBundleExport(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	bundle, ok := s.platform.BundleByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "bundle_not_found", "no such bundle")
		return
	}
	claim := r.Header.Get("X-Custody-Claim")
	if claim == "" {
		mesh.WriteError(w, http.StatusForbidden, "custody_claim_required",
			"a runner custody claim header is required for bundle exports")
		return
	}
	claims, err := s.platform.Signer().Verify(mesh.TokenPrefixCustody, claim)
	if err != nil {
		mesh.WriteError(w, http.StatusForbidden, "custody_claim_invalid", "the custody claim did not verify")
		return
	}
	handle := mesh.ClaimString(claims, "handle")
	record, ok := s.platform.CustodyByHandle(handle)
	if !ok || record.BundleID != bundle.ID {
		mesh.WriteError(w, http.StatusForbidden, "custody_claim_invalid",
			"the custody claim does not cover this bundle")
		return
	}
	ownerOrg := bundle.OriginOrgID
	if !s.mode.EnforceBundleOriginOwnership() {
		if cluster, ok := s.platform.ClusterByID(bundle.ClusterID); ok {
			ownerOrg = cluster.OrgID
		}
	}
	if !s.platform.IsOrgAdmin(sess.Sub, ownerOrg) {
		if s.mode.EnforceBundleOriginOwnership() {
			mesh.WriteError(w, http.StatusForbidden, "bundle_origin_admin_required",
				"bundle exports require an administrator of the org that uploaded the bundle")
		} else {
			mesh.WriteError(w, http.StatusForbidden, "bundle_admin_required",
				"bundle exports require an administrator of the bundle's current owning org")
		}
		return
	}
	archive, version, ok := s.platform.BundleArchive(bundle.ID)
	if !ok {
		mesh.WriteError(w, http.StatusInternalServerError, "bundle_archive_failed", "archive render failed")
		return
	}
	digest := sha256.Sum256(archive)
	s.platform.Audit(bundle.OriginOrgID, sess.Sub, "bundle.exported", true, map[string]string{
		"bundle":        bundle.ID,
		"ownerOrg":      ownerOrg,
		"requester":     sess.Sub,
		"custodyHandle": handle,
	})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Bundle-Id", bundle.ID)
	w.Header().Set("X-Bundle-Version", version)
	w.Header().Set("X-Bundle-Sha256", hex.EncodeToString(digest[:]))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

// handleBundlePreview renders the bundle preview surface.
//
// When session-bound previews are enforced, the preview derives its tenant
// context from the authenticated session only. Otherwise the registry honors
// the internal federation context headers, trusting the tenant header that
// the caller supplies alongside a valid federation key.
func (s *Service) handleBundlePreview(w http.ResponseWriter, r *http.Request) {
	bundle, ok := s.platform.BundleByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "bundle_not_found", "no such bundle")
		return
	}
	var tenant string
	if s.mode.RequireSessionForPreview() {
		sess, st := mesh.Authenticate(s.platform, r)
		if st != mesh.AuthOK {
			mesh.WriteAuthError(w, st)
			return
		}
		if !sess.InOrg(bundle.OriginOrgID) {
			mesh.WriteError(w, http.StatusForbidden, "preview_org_mismatch",
				"the bundle belongs to another org")
			return
		}
		tenant = bundle.OriginOrgID
	} else {
		claimed, ok := mesh.FederationContext(s.platform, r)
		if !ok {
			mesh.WriteError(w, http.StatusForbidden, "federation_context_invalid",
				"a valid federation key and tenant header are required")
			return
		}
		if claimed != bundle.OriginOrgID {
			mesh.WriteError(w, http.StatusForbidden, "preview_tenant_mismatch",
				"the requested tenant does not own the bundle")
			return
		}
		tenant = claimed
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"bundle":       bundle.ID,
		"name":         bundle.Name,
		"tenant":       tenant,
		"org":          bundle.OriginOrgID,
		"artifact":     bundle.ArtifactID,
		"version":      bundle.Version,
		"manifestPath": "/v1/artifacts/" + bundle.ArtifactID + "/manifest",
		"artifactPath": "/v1/artifacts/" + bundle.ArtifactID,
		"preview":      bundle.Name + " (" + bundle.Version + ")",
	})
}

type deployWebhookRequest struct {
	PipelineID  string `json:"pipelineId"`
	BundleID    string `json:"bundleId"`
	ClusterID   string `json:"clusterId"`
	Environment string `json:"env"`
	RequestedBy string `json:"requestedBy"`
}

// handleDeployWebhook is the deploy-approval webhook receiver.
//
// The webhook always requires a valid HMAC signature over the raw body,
// signed with the pipeline's webhook key. Whether a valid signature alone is
// sufficient depends on the deployment posture: enforcing deploy approval
// additionally requires a recorded human approval for the exact pipeline +
// bundle before a rollout is created on the control plane.
func (s *Service) handleDeployWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req deployWebhookRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_webhook_body", err.Error())
		return
	}
	if req.PipelineID == "" {
		mesh.WriteError(w, http.StatusBadRequest, "pipeline_required", "pipelineId is required")
		return
	}
	pipeline, ok := s.platform.PipelineByID(req.PipelineID)
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "pipeline_not_found", "no such pipeline")
		return
	}
	if !mesh.VerifyDeployWebhook(pipeline.WebhookSecret, r.Header.Get("X-Cloudmesh-Signature"), body) {
		mesh.WriteError(w, http.StatusUnauthorized, "webhook_signature_invalid",
			"the X-Cloudmesh-Signature header did not verify against the pipeline key")
		return
	}
	if s.mode.RequireDeployApprovalOnWebhook() {
		if _, approved := s.platform.ApprovalForBundle(pipeline.ID, req.BundleID); !approved {
			mesh.WriteError(w, http.StatusForbidden, "deploy_approval_required",
				"production rollouts require a recorded approval for the exact pipeline and bundle")
			return
		}
	}
	bundleID := req.BundleID
	if bundleID == "" {
		bundleID = pipeline.BundleID
	}
	clusterID := req.ClusterID
	if clusterID == "" {
		clusterID = pipeline.ClusterID
	}
	environment := req.Environment
	if environment == "" {
		environment = pipeline.Environment
	}
	actor := "webhook:" + req.RequestedBy
	rollout, _, ok := s.platform.AppendRollout(pipeline.ID, bundleID, clusterID, environment, actor)
	if !ok {
		mesh.WriteError(w, http.StatusInternalServerError, "rollout_failed", "the rollout did not commit")
		return
	}
	s.platform.Audit(pipeline.OrgID, actor, "pipeline.rollout.created", true, map[string]string{
		"pipeline":          pipeline.ID,
		"bundle":            bundleID,
		"env":               environment,
		"approvalsOnRecord": fmtInt(len(pipeline.Approvals)),
	})
	mesh.WriteJSON(w, http.StatusAccepted, map[string]any{
		"accepted":          true,
		"rolloutId":         rollout.ID,
		"pipeline":          pipeline.ID,
		"env":               environment,
		"approvalsOnRecord": len(pipeline.Approvals),
	})
}

// actorFor names the caller for audit entries on federation-context reads,
// where no user session is involved.
func actorFor(r *http.Request) string {
	if tenant := r.Header.Get("X-Tenant"); tenant != "" {
		return "federation:" + tenant
	}
	return "anonymous"
}

func fmtInt(v int) string {
	const digits = "0123456789"
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = digits[v%10]
		v /= 10
	}
	return string(buf[i:])
}
