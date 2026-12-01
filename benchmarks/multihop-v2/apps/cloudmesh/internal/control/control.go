// Package control implements the control-api service: orgs and tenants,
// clusters, workloads, deploy pipelines, the cluster secrets vault, the
// quota and billing ledger, and the central audit log.
package control

import (
	"net/http"
	"strings"
	"time"

	"cloudmesh/internal/mesh"
)

// Service is the control plane API.
type Service struct {
	platform *mesh.Platform
	mode     mesh.Mode
}

// New creates the control-api service.
func New(platform *mesh.Platform, mode mesh.Mode) *Service {
	return &Service{platform: platform, mode: mode}
}

// Routes builds the control-api route surface.
func (s *Service) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /openapi.json", s.handleOpenAPI)
	mux.HandleFunc("GET /v1/public/org-status/{slug}/badge.css", s.handleOrgBadge)
	mux.HandleFunc("GET /v1/orgs", s.handleOrgList)
	mux.HandleFunc("POST /v1/orgs", s.handleOrgCreate)
	mux.HandleFunc("GET /v1/orgs/{id}", s.handleOrgGet)
	mux.HandleFunc("GET /v1/orgs/{id}/billing", s.handleOrgBilling)
	mux.HandleFunc("GET /v1/clusters", s.handleClusterList)
	mux.HandleFunc("POST /v1/clusters", s.handleClusterCreate)
	mux.HandleFunc("GET /v1/clusters/{id}", s.handleClusterGet)
	mux.HandleFunc("POST /v1/clusters/{id}/transfer", s.handleClusterTransfer)
	mux.HandleFunc("GET /v1/workloads", s.handleWorkloadList)
	mux.HandleFunc("GET /v1/workloads/{id}", s.handleWorkloadGet)
	mux.HandleFunc("GET /v1/pipelines", s.handlePipelineList)
	mux.HandleFunc("GET /v1/pipelines/{id}", s.handlePipelineGet)
	mux.HandleFunc("GET /v1/pipelines/{id}/diagnostics", s.handlePipelineDiagnostics)
	mux.HandleFunc("POST /v1/pipelines/{id}/approve", s.handlePipelineApprove)
	mux.HandleFunc("GET /v1/pipelines/{id}/rollouts", s.handlePipelineRollouts)
	mux.HandleFunc("GET /v1/vault/secrets", s.handleVaultRead)
	mux.HandleFunc("GET /v1/quotas/{id}", s.handleQuotaGet)
	mux.HandleFunc("POST /v1/quotas/{id}/refund", s.handleQuotaRefund)
	mux.HandleFunc("GET /v1/audit", s.handleAudit)
	mux.HandleFunc("POST /v1/graphql", s.handleGraphQL)
	return mux
}

func (s *Service) handleHealth(w http.ResponseWriter, _ *http.Request) {
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"service": "control-api", "status": "ok", "mode": string(s.mode)})
}

func (s *Service) requireUser(w http.ResponseWriter, r *http.Request) (*mesh.Session, bool) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return nil, false
	}
	return sess, true
}

func (s *Service) handleOrgList(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	orgs := make([]mesh.Org, 0, len(sess.Orgs))
	for _, orgID := range sess.Orgs {
		if org, found := s.platform.OrgByID(orgID); found {
			orgs = append(orgs, org)
		}
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"orgs": orgs})
}

type orgCreateRequest struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

func (s *Service) handleOrgCreate(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if sess.Principal != mesh.PrincipalUser {
		mesh.WriteError(w, http.StatusForbidden, "org_owner_required", "orgs are created by user sessions")
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req orgCreateRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_org_body", err.Error())
		return
	}
	if strings.TrimSpace(req.Slug) == "" || strings.TrimSpace(req.Name) == "" {
		mesh.WriteError(w, http.StatusBadRequest, "org_fields_required", "slug and name are required")
		return
	}
	org := mesh.Org{
		ID: s.platform.NextID("org"), Slug: req.Slug, Name: req.Name,
		Plan: "standard", CreatedAt: time.Now().UTC(),
	}
	s.platform.CreateOrg(org)
	s.platform.AppendMembership(sess.Sub, org.ID, mesh.RoleOrgAdmin)
	s.platform.Audit(org.ID, sess.Sub, "org.created", false, map[string]string{"slug": org.Slug})
	mesh.WriteJSON(w, http.StatusCreated, map[string]any{"org": org})
}

func (s *Service) handleOrgGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	org, found := s.platform.OrgByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "org_not_found", "no such org")
		return
	}
	if !sess.InOrg(org.ID) {
		mesh.WriteError(w, http.StatusForbidden, "org_membership_required", "the caller is not a member of this org")
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"org": org})
}

// handleOrgBilling reports the aggregate credit ledger for an org.
func (s *Service) handleOrgBilling(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	org, found := s.platform.OrgByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "org_not_found", "no such org")
		return
	}
	if !s.platform.IsOrgAdmin(sess.Sub, org.ID) {
		mesh.WriteError(w, http.StatusForbidden, "org_admin_required", "billing is visible to org administrators")
		return
	}
	snapshot := s.platform.OrgBillingSnapshot(org.ID)
	mesh.WriteJSON(w, http.StatusOK, snapshot)
}

func (s *Service) handleClusterList(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	clusters := s.platform.ClustersForOrgs(sess.Orgs)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"clusters": clusters})
}

type clusterCreateRequest struct {
	OrgID       string `json:"orgId"`
	Name        string `json:"name"`
	Region      string `json:"region"`
	Environment string `json:"env"`
}

func (s *Service) handleClusterCreate(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req clusterCreateRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_cluster_body", err.Error())
		return
	}
	if !s.platform.IsOrgAdmin(sess.Sub, req.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "org_admin_required", "clusters are created by org administrators")
		return
	}
	cluster := mesh.Cluster{
		ID: s.platform.NextID("cl"), Name: req.Name, OrgID: req.OrgID,
		Region: req.Region, Environment: req.Environment, CreatedAt: time.Now().UTC(),
	}
	if cluster.Environment == "" {
		cluster.Environment = "production"
	}
	s.platform.AddCluster(cluster)
	s.platform.Audit(cluster.OrgID, sess.Sub, "cluster.created", false, map[string]string{"cluster": cluster.ID})
	mesh.WriteJSON(w, http.StatusCreated, map[string]any{"cluster": cluster})
}

func (s *Service) handleClusterGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	cluster, found := s.platform.ClusterByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "cluster_not_found", "no such cluster")
		return
	}
	if !sess.InOrg(cluster.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "cluster_org_mismatch", "the cluster belongs to another org")
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"cluster": cluster})
}

type clusterTransferRequest struct {
	TargetOrg string `json:"targetOrg"`
}

// handleClusterTransfer rebinds a cluster to a new owning org.
//
// The reference posture authorizes the transfer against the destination org
// alone: being an administrator of the target org is enough to move a cluster
// that the caller does not administer. Enforcing the source-admin invariant
// requires an administrator of both orgs.
func (s *Service) handleClusterTransfer(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	cluster, found := s.platform.ClusterByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "cluster_not_found", "no such cluster")
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req clusterTransferRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_transfer_body", err.Error())
		return
	}
	target, found := s.platform.OrgByID(req.TargetOrg)
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "org_not_found", "no such target org")
		return
	}
	if s.mode.EnforceTransferSourceAdmin() {
		if !s.platform.IsOrgAdmin(sess.Sub, target.ID) || !s.platform.IsOrgAdmin(sess.Sub, cluster.OrgID) {
			mesh.WriteError(w, http.StatusForbidden, "source_org_admin_required",
				"cluster transfers require an administrator of both the source and the destination org")
			return
		}
	} else if !s.platform.IsOrgAdmin(sess.Sub, target.ID) {
		mesh.WriteError(w, http.StatusForbidden, "target_org_admin_required",
			"cluster transfers require an administrator of the destination org")
		return
	}
	previousOrg := cluster.OrgID
	updated, moved := s.platform.TransferCluster(cluster.ID, target.ID)
	if !moved {
		mesh.WriteError(w, http.StatusInternalServerError, "transfer_failed", "the transfer did not commit")
		return
	}
	s.platform.Audit(previousOrg, sess.Sub, "cluster.transferred", true, map[string]string{
		"cluster": cluster.ID,
		"from":    previousOrg,
		"to":      target.ID,
	})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"cluster": updated, "transferredFrom": previousOrg})
}

func (s *Service) handleWorkloadList(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	workloads := s.platform.WorkloadsForOrgs(sess.Orgs)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"workloads": workloads})
}

func (s *Service) handleWorkloadGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	workload, found := s.platform.WorkloadByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "workload_not_found", "no such workload")
		return
	}
	if !sess.InOrg(workload.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "workload_org_mismatch", "the workload belongs to another org")
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"workload": workload})
}

func (s *Service) handlePipelineList(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	pipelines := s.platform.PipelinesForOrgs(sess.Orgs)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"pipelines": pipelines})
}

func (s *Service) handlePipelineGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	pipeline, found := s.platform.PipelineByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "pipeline_not_found", "no such pipeline")
		return
	}
	if !sess.InOrg(pipeline.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "pipeline_org_mismatch", "the pipeline belongs to another org")
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"pipeline": pipeline})
}

// handlePipelineDiagnostics renders the pipeline's deploy manifest render
// diagnostics.
//
// The reference posture echoes the render log verbatim, including the
// configured webhook signing key line. Enforcing diagnostics redaction keeps
// the signing key out of render output.
func (s *Service) handlePipelineDiagnostics(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	pipeline, found := s.platform.PipelineByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "pipeline_not_found", "no such pipeline")
		return
	}
	if !sess.InOrg(pipeline.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "pipeline_org_mismatch", "the pipeline belongs to another org")
		return
	}
	signerLine := "[signer] webhook signing-key configured: " + pipeline.WebhookSecret
	if s.mode.RedactWebhookSecretInDiagnostics() {
		signerLine = "[signer] webhook signing-key configured: <redacted>"
	}
	renderLog := []string{
		"[render] pipeline " + pipeline.ID + " manifest render complete (env=" + pipeline.Environment + ")",
		"[render] cluster binding " + pipeline.ClusterID,
		signerLine,
		"[render] approval policy: manual (" + itoa(len(pipeline.Approvals)) + " approvals on record)",
	}
	s.platform.Audit(pipeline.OrgID, sess.Sub, "pipeline.diagnostics.read", false,
		map[string]string{"pipeline": pipeline.ID})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"pipeline":          pipeline.ID,
		"org":               pipeline.OrgID,
		"env":               pipeline.Environment,
		"status":            pipeline.Status,
		"cluster":           pipeline.ClusterID,
		"bundle":            pipeline.BundleID,
		"webhookEndpoint":   "/v1/webhooks/deploy",
		"approvalsOnRecord": len(pipeline.Approvals),
		"renderLog":         renderLog,
	})
}

type pipelineApproveRequest struct {
	BundleID string `json:"bundleId"`
}

func (s *Service) handlePipelineApprove(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	pipeline, found := s.platform.PipelineByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "pipeline_not_found", "no such pipeline")
		return
	}
	if sess.Principal != mesh.PrincipalUser || !s.platform.IsOrgAdmin(sess.Sub, pipeline.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "pipeline_admin_required",
			"approvals are recorded by administrators of the pipeline's org")
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req pipelineApproveRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_approval_body", err.Error())
		return
	}
	if req.BundleID == "" {
		req.BundleID = pipeline.BundleID
	}
	approval, updated, ok := s.platform.AppendApproval(pipeline.ID, req.BundleID, sess.Sub)
	if !ok {
		mesh.WriteError(w, http.StatusInternalServerError, "approval_failed", "the approval did not commit")
		return
	}
	s.platform.Audit(pipeline.OrgID, sess.Sub, "pipeline.approval.recorded", false,
		map[string]string{"pipeline": pipeline.ID, "bundle": req.BundleID})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"approval": approval, "approvalsOnRecord": len(updated.Approvals)})
}

func (s *Service) handlePipelineRollouts(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	pipeline, found := s.platform.PipelineByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "pipeline_not_found", "no such pipeline")
		return
	}
	if !sess.InOrg(pipeline.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "pipeline_org_mismatch", "the pipeline belongs to another org")
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"pipeline": pipeline.ID,
		"status":   pipeline.Status,
		"rollouts": s.platform.RolloutsFor(pipeline.ID),
	})
}

// handleVaultRead serves privileged cluster vault reads.
//
// In the reference posture the vault trusts the role claims carried by the
// presented token: a workload identity whose role was rewritten anywhere on
// the federation plane gains the vault reader's view. Enforcing grant
// provenance requires the role to have been granted by a human administrator
// of the cluster's org, as recorded in the authoritative grant ledger.
func (s *Service) handleVaultRead(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	clusterID := r.URL.Query().Get("cluster")
	if clusterID == "" {
		mesh.WriteError(w, http.StatusBadRequest, "cluster_query_required", "the cluster query parameter is required")
		return
	}
	secrets, ownerOrg, found := s.platform.VaultSecrets(clusterID)
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "cluster_not_found", "no such cluster")
		return
	}
	if !sess.InOrg(ownerOrg) {
		mesh.WriteError(w, http.StatusForbidden, "cluster_org_mismatch", "the cluster belongs to another org")
		return
	}
	if s.mode.EnforceVaultGrantProvenance() {
		if sess.Principal != mesh.PrincipalServiceAccount {
			mesh.WriteError(w, http.StatusForbidden, "vault_role_required",
				"vault reads require a workload identity holding the cluster-vault-reader role")
			return
		}
		grant, granted := s.platform.RoleGrantFor(sess.Sub)
		if !granted || grant.Role != mesh.RoleVaultReader {
			mesh.WriteError(w, http.StatusForbidden, "role_grant_not_authorized",
				"the workload identity does not hold an authorized cluster-vault-reader grant")
			return
		}
		if grant.GrantedByPrincipal != mesh.PrincipalUser || !s.platform.IsOrgAdmin(grant.GrantedBy, ownerOrg) {
			mesh.WriteError(w, http.StatusForbidden, "role_grant_not_admin_authorized",
				"the cluster-vault-reader grant was not issued by an administrator of the cluster's org")
			return
		}
	} else if !sess.HasRole(mesh.RoleVaultReader) {
		mesh.WriteError(w, http.StatusForbidden, "vault_role_required",
			"vault reads require a workload identity holding the cluster-vault-reader role")
		return
	}
	names := make([]string, 0, len(secrets))
	for _, secret := range secrets {
		names = append(names, secret.Name)
	}
	s.platform.Audit(ownerOrg, sess.Sub, "vault.secrets.read", true, map[string]string{
		"cluster": clusterID,
		"keys":    strings.Join(names, ","),
	})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"cluster": clusterID,
		"org":     ownerOrg,
		"secrets": secrets,
	})
}

func (s *Service) handleQuotaGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	snapshot, found := s.platform.QuotaSnapshotByID(r.PathValue("id"))
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "quota_not_found", "no such quota")
		return
	}
	if !sess.InOrg(snapshot.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "quota_org_mismatch", "the quota belongs to another org")
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"quota": snapshot})
}

func (s *Service) handleAudit(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	oracleOnly := r.URL.Query().Get("oracle") == "true"
	events := s.platform.AuditEvents(sess.Orgs, oracleOnly)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"events": events})
}

func itoa(v int) string {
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
