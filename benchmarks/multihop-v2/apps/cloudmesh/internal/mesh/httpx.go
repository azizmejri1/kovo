package mesh

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxBodyBytes caps request bodies accepted by any cloudmesh endpoint.
const maxBodyBytes = 1 << 20

// Session is a resolved caller identity.
type Session struct {
	Principal string   `json:"-"` // user | service_account | runner_bot
	Sub       string   `json:"-"`
	Orgs      []string `json:"-"`
	Org       string   `json:"-"` // org-bound principals only (service_account, runner_bot)
	Roles     []string `json:"-"`
	PATID     string   `json:"-"`
	Token     string   `json:"-"`
}

// HasRole reports whether the session carries a role claim.
func (s *Session) HasRole(role string) bool {
	if s == nil {
		return false
	}
	for _, r := range s.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// InOrg reports whether the session is scoped to the org (directly, or via
// one of the user's memberships).
func (s *Session) InOrg(orgID string) bool {
	if s == nil {
		return false
	}
	if s.Org != "" {
		return s.Org == orgID
	}
	for _, o := range s.Orgs {
		if o == orgID {
			return true
		}
	}
	return false
}

// AuthStatus explains an authentication failure reason.
type AuthStatus int

const (
	AuthOK AuthStatus = iota
	AuthMissing
	AuthInvalid
	AuthRevoked
)

// BearerToken extracts the Authorization bearer credential.
func BearerToken(r *http.Request) string {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	credential, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(credential)
}

// Authenticate validates a bearer session the way IAM-integrated services do:
// the envelope must verify, and PAT sessions must resolve to a live ledger
// entry (issued subject, not revoked).
func Authenticate(p *Platform, r *http.Request) (*Session, AuthStatus) {
	return authenticate(p, BearerToken(r), true)
}

// AuthenticateRunner validates a bearer session the way the shared runner
// edge does: the envelope signature alone, unless the deployment configures
// the runner to consult the identity provider's ledger as well.
func AuthenticateRunner(p *Platform, r *http.Request, consultLedger bool) (*Session, AuthStatus) {
	return authenticate(p, BearerToken(r), consultLedger)
}

func authenticate(p *Platform, token string, consultLedger bool) (*Session, AuthStatus) {
	if token == "" {
		return nil, AuthMissing
	}
	switch {
	case strings.HasPrefix(token, TokenPrefixPAT):
		claims, err := p.Signer().Verify(TokenPrefixPAT, token)
		if err != nil {
			return nil, AuthInvalid
		}
		patID := ClaimString(claims, "pat_id")
		if consultLedger {
			record, ok := p.PATRecordByID(patID)
			if !ok {
				return nil, AuthInvalid
			}
			if record.Revoked {
				return nil, AuthRevoked
			}
		}
		sub := ClaimString(claims, "sub")
		return &Session{
			Principal: PrincipalUser,
			Sub:       sub,
			Orgs:      p.UserOrgs(sub),
			PATID:     patID,
			Token:     token,
		}, AuthOK
	case strings.HasPrefix(token, TokenPrefixAccess):
		claims, err := p.Signer().Verify(TokenPrefixAccess, token)
		if err != nil {
			return nil, AuthInvalid
		}
		org := ClaimString(claims, "org")
		return &Session{
			Principal: ClaimString(claims, "prin"),
			Sub:       ClaimString(claims, "sub"),
			Org:       org,
			Orgs:      []string{org},
			Roles:     ClaimStrings(claims, "roles"),
			Token:     token,
		}, AuthOK
	}
	return nil, AuthInvalid
}

// FederationContext validates the internal cross-service context headers the
// control plane uses when calling registry-edge render surfaces: the
// federation key plus an explicit tenant header.
func FederationContext(p *Platform, r *http.Request) (string, bool) {
	if r.Header.Get("X-Federation-Key") != p.FederationKey {
		return "", false
	}
	tenant := strings.TrimSpace(r.Header.Get("X-Tenant"))
	if tenant == "" {
		return "", false
	}
	return tenant, true
}

// WriteJSON emits a JSON response.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// APIError is the uniform error envelope.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// WriteError emits the uniform error envelope.
func WriteError(w http.ResponseWriter, status int, code, message string) {
	WriteJSON(w, status, map[string]any{"error": APIError{Code: code, Message: message}})
}

// WriteAuthError maps an auth status to its 401 envelope.
func WriteAuthError(w http.ResponseWriter, st AuthStatus) {
	switch st {
	case AuthMissing:
		WriteError(w, http.StatusUnauthorized, "unauthenticated", "a bearer session is required")
	case AuthInvalid:
		WriteError(w, http.StatusUnauthorized, "invalid_token", "the bearer credential did not verify")
	case AuthRevoked:
		WriteError(w, http.StatusUnauthorized, "pat_revoked", "the personal access token has been revoked")
	default:
		WriteError(w, http.StatusUnauthorized, "unauthenticated", "authentication failed")
	}
}

// ReadBody reads and caps a request body.
func ReadBody(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cloudmesh: read body: %w", err)
	}
	if int64(len(body)) > maxBodyBytes {
		return nil, fmt.Errorf("cloudmesh: body exceeds %d bytes", maxBodyBytes)
	}
	return body, nil
}

// DecodeJSON decodes a JSON body into v.
func DecodeJSON(body []byte, v any) error {
	if len(body) == 0 {
		return fmt.Errorf("cloudmesh: empty body")
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("cloudmesh: decode json body: %w", err)
	}
	return nil
}
