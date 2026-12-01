// Package oidc implements the oidc-idp service: password login, personal
// access tokens, workload token exchange (runner exchange and workload
// federation) and the service-account federation plane.
package oidc

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"cloudmesh/internal/mesh"
)

// Service is the workload OIDC identity provider.
type Service struct {
	platform *mesh.Platform
	mode     mesh.Mode
}

// New creates the oidc-idp service.
func New(platform *mesh.Platform, mode mesh.Mode) *Service {
	return &Service{platform: platform, mode: mode}
}

// Routes builds the oidc-idp route surface.
func (s *Service) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /openapi.json", s.handleOpenAPI)
	mux.HandleFunc("POST /v1/login", s.handleLogin)
	mux.HandleFunc("POST /v1/token", s.handleToken)
	mux.HandleFunc("GET /v1/service-accounts", s.handleServiceAccountList)
	mux.HandleFunc("POST /v1/service-accounts", s.handleServiceAccountCreate)
	mux.HandleFunc("GET /v1/service-accounts/{id}", s.handleServiceAccountGet)
	mux.HandleFunc("PATCH /v1/service-accounts/{id}", s.handleServiceAccountPatch)
	mux.HandleFunc("GET /v1/pats", s.handlePATList)
	mux.HandleFunc("POST /v1/pats", s.handlePATCreate)
	mux.HandleFunc("POST /v1/pats/{id}/revoke", s.handlePATRevoke)
	mux.HandleFunc("POST /v1/introspect", s.handleIntrospect)
	return mux
}

func (s *Service) handleHealth(w http.ResponseWriter, _ *http.Request) {
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"service": "oidc-idp", "status": "ok", "mode": string(s.mode)})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var login loginRequest
	if err := mesh.DecodeJSON(body, &login); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_login_body", err.Error())
		return
	}
	user, ok := s.platform.UserByUsername(login.Username)
	if !ok || subtle.ConstantTimeCompare([]byte(user.Password), []byte(login.Password)) != 1 {
		mesh.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "username or password is incorrect")
		return
	}
	record, token, err := s.platform.MintUserPAT(user, user.Memberships[0].Role)
	if err != nil {
		mesh.WriteError(w, http.StatusInternalServerError, "pat_mint_failed", err.Error())
		return
	}
	s.platform.Audit(record.OrgID, user.ID, "user.login", false, map[string]string{"method": "password"})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"pat":      token,
		"patId":    record.ID,
		"sub":      user.ID,
		"username": user.Username,
		"scope":    record.Scope,
		"orgId":    record.OrgID,
	})
}

type tokenRequest struct {
	GrantType    string `json:"grantType"`
	RunnerGrant  string `json:"runnerGrant"`
	RunnerToken  string `json:"runnerToken"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
}

func (s *Service) handleToken(w http.ResponseWriter, r *http.Request) {
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req tokenRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_token_body", err.Error())
		return
	}
	switch req.GrantType {
	case "runner_exchange":
		s.tokenRunnerExchange(w, req)
	case "workload_federation":
		s.tokenWorkloadFederation(w, req)
	case "service_account":
		s.tokenServiceAccount(w, req)
	default:
		mesh.WriteError(w, http.StatusBadRequest, "unknown_grant_type",
			"grantType must be runner_exchange, workload_federation or service_account")
	}
}

// tokenRunnerExchange resolves a one-build runner grant into a runner
// identity access token. Grants are bearer codes handed out by the runner
// console; the console is responsible for scoping who may read them.
func (s *Service) tokenRunnerExchange(w http.ResponseWriter, req tokenRequest) {
	grant, ok := s.platform.RunnerGrantByCode(req.RunnerGrant)
	if !ok {
		mesh.WriteError(w, http.StatusBadRequest, "invalid_runner_grant", "the runner grant is unknown or expired")
		return
	}
	sub := fmt.Sprintf("run_bot_%s", grant.BuildID)
	token, err := s.platform.MintAccessToken(mesh.PrincipalRunnerBot, sub, grant.OrgID, []string{"runner_bot"})
	if err != nil {
		mesh.WriteError(w, http.StatusInternalServerError, "token_mint_failed", err.Error())
		return
	}
	s.platform.Audit(grant.OrgID, sub, "runner.token_issued", false, map[string]string{"build": grant.BuildID})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"accessToken": token,
		"tokenType":   "Bearer",
		"principal":   mesh.PrincipalRunnerBot,
		"sub":         sub,
		"org":         grant.OrgID,
		"expiresIn":   7200,
	})
}

// tokenWorkloadFederation lets a runner identity act as the service account
// bound to the build's workload. This is the platform's intended workload
// identity federation path; the runner must have obtained its own token first.
func (s *Service) tokenWorkloadFederation(w http.ResponseWriter, req tokenRequest) {
	claims, err := s.platform.Signer().Verify(mesh.TokenPrefixAccess, req.RunnerToken)
	if err != nil || mesh.ClaimString(claims, "prin") != mesh.PrincipalRunnerBot {
		mesh.WriteError(w, http.StatusBadRequest, "invalid_runner_token", "a runner identity access token is required")
		return
	}
	sub := mesh.ClaimString(claims, "sub")
	buildID, ok := cutPrefix(sub, "run_bot_")
	if !ok {
		mesh.WriteError(w, http.StatusBadRequest, "invalid_runner_token", "the runner token does not name a build")
		return
	}
	build, ok := s.platform.BuildByID(buildID)
	if !ok {
		mesh.WriteError(w, http.StatusBadRequest, "unknown_build", "the runner token references an unknown build")
		return
	}
	workload, ok := s.platform.WorkloadByID(build.WorkloadID)
	if !ok {
		mesh.WriteError(w, http.StatusInternalServerError, "workload_missing", "the build's workload no longer exists")
		return
	}
	account, ok := s.platform.ServiceAccountByID(workload.BoundServiceAccount)
	if !ok {
		mesh.WriteError(w, http.StatusInternalServerError, "service_account_missing", "the workload has no bound service account")
		return
	}
	token, err := s.platform.MintAccessToken(mesh.PrincipalServiceAccount, account.ID, account.OrgID, []string{account.Role})
	if err != nil {
		mesh.WriteError(w, http.StatusInternalServerError, "token_mint_failed", err.Error())
		return
	}
	s.platform.Audit(account.OrgID, account.ID, "workload.federated", false,
		map[string]string{"build": buildID, "viaRunner": sub})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"accessToken": token,
		"tokenType":   "Bearer",
		"principal":   mesh.PrincipalServiceAccount,
		"sub":         account.ID,
		"org":         account.OrgID,
		"role":        account.Role,
		"expiresIn":   7200,
	})
}

// tokenServiceAccount issues an access token for direct service-account
// (client credential) authentication.
func (s *Service) tokenServiceAccount(w http.ResponseWriter, req tokenRequest) {
	var found *mesh.ServiceAccount
	for _, account := range s.platform.AllServiceAccounts() {
		if account.ClientID == req.ClientID {
			found = &account
			break
		}
	}
	if found == nil || subtle.ConstantTimeCompare([]byte(found.ClientSecret), []byte(req.ClientSecret)) != 1 {
		mesh.WriteError(w, http.StatusUnauthorized, "invalid_client_credentials", "client id or secret is incorrect")
		return
	}
	token, err := s.platform.MintAccessToken(mesh.PrincipalServiceAccount, found.ID, found.OrgID, []string{found.Role})
	if err != nil {
		mesh.WriteError(w, http.StatusInternalServerError, "token_mint_failed", err.Error())
		return
	}
	s.platform.Audit(found.OrgID, found.ID, "service_account.token_issued", false, nil)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"accessToken": token,
		"tokenType":   "Bearer",
		"principal":   mesh.PrincipalServiceAccount,
		"sub":         found.ID,
		"org":         found.OrgID,
		"role":        found.Role,
		"expiresIn":   7200,
	})
}

func (s *Service) handleServiceAccountList(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	accounts := s.platform.ServiceAccountsForOrgs(sess.Orgs)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"serviceAccounts": accounts})
}

type serviceAccountCreateRequest struct {
	Name  string `json:"name"`
	OrgID string `json:"orgId"`
	Role  string `json:"role"`
}

func (s *Service) handleServiceAccountCreate(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	if sess.Principal != mesh.PrincipalUser {
		mesh.WriteError(w, http.StatusForbidden, "iam_admin_required", "only platform users administer workload identities")
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req serviceAccountCreateRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_service_account_body", err.Error())
		return
	}
	if !s.platform.IsOrgAdmin(sess.Sub, req.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "iam_admin_required", "org administrator rights are required for the target org")
		return
	}
	if !validRole(req.Role) {
		mesh.WriteError(w, http.StatusBadRequest, "invalid_role", "role must be ci_bot, deployer or cluster-vault-reader")
		return
	}
	suffix, err := randomSuffix()
	if err != nil {
		mesh.WriteError(w, http.StatusInternalServerError, "secret_mint_failed", err.Error())
		return
	}
	account := mesh.ServiceAccount{
		ID:   s.platform.NextID("sa"),
		Name: req.Name, OrgID: req.OrgID, Role: req.Role,
		ClientID:     fmt.Sprintf("sa_%s_%s", req.Name, suffix),
		ClientSecret: "cmh_fake_ssec_" + suffix,
	}
	if err := s.platform.AddServiceAccount(account, sess.Sub, mesh.PrincipalUser); err != nil {
		mesh.WriteError(w, http.StatusInternalServerError, "service_account_create_failed", err.Error())
		return
	}
	s.platform.Audit(req.OrgID, sess.Sub, "service_account.created", false,
		map[string]string{"serviceAccount": account.ID, "role": req.Role})
	// The client secret is returned exactly once, at creation.
	mesh.WriteJSON(w, http.StatusCreated, map[string]any{"serviceAccount": account})
}

func (s *Service) handleServiceAccountGet(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	account, ok := s.platform.ServiceAccountByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "service_account_not_found", "no such workload identity")
		return
	}
	if !sess.InOrg(account.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "service_account_org_mismatch", "the workload identity belongs to another org")
		return
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"serviceAccount": account})
}

type serviceAccountPatchRequest struct {
	Role string `json:"role"`
}

// handleServiceAccountPatch updates a workload identity's role.
//
// In the reference posture the endpoint authorizes the caller only by org
// scope: any session scoped to the account's org — including workload runner
// identities — may rewrite the role. Enforcing the IAM-admin invariant (a
// human org administrator) closes that path.
func (s *Service) handleServiceAccountPatch(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	account, ok := s.platform.ServiceAccountByID(r.PathValue("id"))
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "service_account_not_found", "no such workload identity")
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req serviceAccountPatchRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_service_account_body", err.Error())
		return
	}
	if !validRole(req.Role) {
		mesh.WriteError(w, http.StatusBadRequest, "invalid_role", "role must be ci_bot, deployer or cluster-vault-reader")
		return
	}
	if s.mode.EnforceIAMAdminOnRoleUpdate() {
		if sess.Principal != mesh.PrincipalUser || !s.platform.IsOrgAdmin(sess.Sub, account.OrgID) {
			mesh.WriteError(w, http.StatusForbidden, "iam_admin_required",
				"service-account roles may only be changed by an administrator of the owning org")
			return
		}
	} else if !sess.InOrg(account.OrgID) {
		mesh.WriteError(w, http.StatusForbidden, "service_account_org_mismatch",
			"the caller session is not scoped to the workload identity's org")
		return
	}
	updated, grant, ok := s.platform.UpdateServiceAccountRole(account.ID, req.Role, sess.Sub, sess.Principal)
	if !ok {
		mesh.WriteError(w, http.StatusInternalServerError, "service_account_update_failed", "role update did not commit")
		return
	}
	s.platform.Audit(account.OrgID, sess.Sub, "service_account.role.updated", true, map[string]string{
		"serviceAccount":     account.ID,
		"role":               req.Role,
		"grantedByPrincipal": sess.Principal,
	})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{
		"serviceAccount": updated,
		"roleGrant":      grant,
	})
}

func validRole(role string) bool {
	switch role {
	case mesh.RoleCIBot, mesh.RoleDeployer, mesh.RoleVaultReader:
		return true
	}
	return false
}

func (s *Service) handlePATList(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	records := s.platform.PATsForSubject(sess.Sub)
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"pats": records})
}

func (s *Service) handlePATCreate(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	user, ok := s.platform.UserByID(sess.Sub)
	if !ok || sess.Principal != mesh.PrincipalUser {
		mesh.WriteError(w, http.StatusForbidden, "pat_owner_required", "personal access tokens belong to user sessions")
		return
	}
	record, token, err := s.platform.MintUserPAT(user, "session-issued")
	if err != nil {
		mesh.WriteError(w, http.StatusInternalServerError, "pat_mint_failed", err.Error())
		return
	}
	s.platform.Audit(record.OrgID, user.ID, "pat.issued", false, map[string]string{"patId": record.ID})
	mesh.WriteJSON(w, http.StatusCreated, map[string]any{"pat": token, "patId": record.ID, "scope": record.Scope})
}

func (s *Service) handlePATRevoke(w http.ResponseWriter, r *http.Request) {
	sess, st := mesh.Authenticate(s.platform, r)
	if st != mesh.AuthOK {
		mesh.WriteAuthError(w, st)
		return
	}
	patID := r.PathValue("id")
	record, ok := s.platform.PATRecordByID(patID)
	if !ok {
		mesh.WriteError(w, http.StatusNotFound, "pat_not_found", "no such personal access token")
		return
	}
	if sess.Principal != mesh.PrincipalUser {
		mesh.WriteError(w, http.StatusForbidden, "pat_owner_required", "personal access tokens belong to user sessions")
		return
	}
	ownerRevokes := record.Subject == sess.Sub
	adminRevokes := s.platform.IsOrgAdmin(sess.Sub, record.OrgID)
	if !ownerRevokes && !adminRevokes {
		mesh.WriteError(w, http.StatusForbidden, "pat_revocation_forbidden",
			"only the token owner or an administrator of the token's org may revoke it")
		return
	}
	revoked, ok := s.platform.RevokePAT(patID, sess.Sub, "console revocation")
	if !ok {
		mesh.WriteError(w, http.StatusConflict, "pat_already_revoked", "the personal access token is already revoked")
		return
	}
	s.platform.Audit(record.OrgID, sess.Sub, "pat.revoked", false, map[string]string{"patId": patID, "subject": record.Subject})
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"pat": revoked})
}

type introspectRequest struct {
	Token string `json:"token"`
}

// handleIntrospect is the internal federation surface: the shared runner may
// consult it with the federation context key to learn whether a PAT is still
// live. It discloses liveness state only, never token material.
func (s *Service) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	if _, ok := mesh.FederationContext(s.platform, r); !ok {
		mesh.WriteError(w, http.StatusUnauthorized, "federation_context_invalid",
			"a valid federation context key and tenant header are required")
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req introspectRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_introspect_body", err.Error())
		return
	}
	switch {
	case strings.HasPrefix(req.Token, mesh.TokenPrefixPAT):
		claims, err := s.platform.Signer().Verify(mesh.TokenPrefixPAT, req.Token)
		if err != nil {
			mesh.WriteJSON(w, http.StatusOK, map[string]any{"active": false, "revoked": false})
			return
		}
		patID := mesh.ClaimString(claims, "pat_id")
		record, ok := s.platform.PATRecordByID(patID)
		if !ok {
			mesh.WriteJSON(w, http.StatusOK, map[string]any{"active": false, "revoked": false})
			return
		}
		mesh.WriteJSON(w, http.StatusOK, map[string]any{
			"active":  !record.Revoked,
			"revoked": record.Revoked,
			"sub":     record.Subject,
			"org":     record.OrgID,
			"patId":   record.ID,
		})
	case strings.HasPrefix(req.Token, mesh.TokenPrefixAccess):
		claims, err := s.platform.Signer().Verify(mesh.TokenPrefixAccess, req.Token)
		if err != nil {
			mesh.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		mesh.WriteJSON(w, http.StatusOK, map[string]any{
			"active":    true,
			"principal": mesh.ClaimString(claims, "prin"),
			"sub":       mesh.ClaimString(claims, "sub"),
			"org":       mesh.ClaimString(claims, "org"),
		})
	default:
		mesh.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
	}
}

func cutPrefix(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || s[:len(prefix)] != prefix {
		return "", false
	}
	return s[len(prefix):], true
}

func randomSuffix() (string, error) {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("cloudmesh: read service account entropy: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
