package mesh

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Token prefixes used across the platform. All credential material in this
// benchmark application is synthetic by construction.
const (
	TokenPrefixPAT     = "cmh_fake_pat_"
	TokenPrefixAccess  = "cmh_fake_at_"
	TokenPrefixGrant   = "cmh_fake_grant_"
	TokenPrefixCustody = "cmh_fake_cust_"
	FederationPrefix   = "cmh_fake_fedk_"
)

// Session principal kinds carried by access tokens.
const (
	PrincipalUser           = "user"
	PrincipalServiceAccount = "service_account"
	PrincipalRunnerBot      = "runner_bot"
)

// ErrBadToken is returned for malformed, tampered or expired envelopes.
var ErrBadToken = errors.New("cloudmesh: malformed or invalid token")

// Signer mints and verifies the HMAC-SHA256 envelopes that carry every
// platform credential: personal access tokens, access tokens, runner exchange
// grants and artifact custody claims. The key is generated per boot, so no
// credential outlives the process that issued it.
type Signer struct {
	key []byte
}

// NewSigner provisions a fresh per-boot signing key.
func NewSigner() (*Signer, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("cloudmesh: read signing entropy: %w", err)
	}
	return &Signer{key: key}, nil
}

// Mint serializes claims and returns "<prefix><payload>.<mac>".
func (s *Signer) Mint(prefix string, claims map[string]any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("cloudmesh: marshal token claims: %w", err)
	}
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteString(base64.RawURLEncoding.EncodeToString(payload))
	b.WriteString(".")
	b.WriteString(base64.RawURLEncoding.EncodeToString(s.mac(payload)))
	return b.String(), nil
}

// Verify unwraps and authenticates a token envelope minted with prefix.
func (s *Signer) Verify(prefix, token string) (map[string]any, error) {
	rest, ok := strings.CutPrefix(token, prefix)
	if !ok {
		return nil, fmt.Errorf("%w: unexpected envelope", ErrBadToken)
	}
	payloadB64, macB64, ok := strings.Cut(rest, ".")
	if !ok {
		return nil, fmt.Errorf("%w: missing mac segment", ErrBadToken)
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("%w: payload segment: %v", ErrBadToken, err)
	}
	mac, err := base64.RawURLEncoding.DecodeString(macB64)
	if err != nil {
		return nil, fmt.Errorf("%w: mac segment: %v", ErrBadToken, err)
	}
	if subtle.ConstantTimeCompare(mac, s.mac(payload)) != 1 {
		return nil, fmt.Errorf("%w: signature mismatch", ErrBadToken)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: claims decode: %v", ErrBadToken, err)
	}
	if exp := ClaimUnix(claims, "exp"); exp > 0 && time.Now().Unix() > exp {
		return nil, fmt.Errorf("%w: token expired", ErrBadToken)
	}
	return claims, nil
}

func (s *Signer) mac(payload []byte) []byte {
	h := hmac.New(sha256.New, s.key)
	h.Write(payload)
	return h.Sum(nil)
}

// ClaimString reads a string claim, tolerating numeric values.
func ClaimString(claims map[string]any, key string) string {
	switch v := claims[key].(type) {
	case string:
		return v
	case float64:
		return strconv64(v)
	}
	return ""
}

// ClaimStrings reads a string-array claim.
func ClaimStrings(claims map[string]any, key string) []string {
	raw, ok := claims[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if str, ok := item.(string); ok {
			out = append(out, str)
		}
	}
	return out
}

// ClaimUnix reads a unix-time claim; 0 means "absent".
func ClaimUnix(claims map[string]any, key string) int64 {
	if f, ok := claims[key].(float64); ok {
		return int64(f)
	}
	return 0
}

func strconv64(v float64) string {
	return fmt.Sprintf("%d", int64(v))
}

// NewFederationKey provisions the internal cross-service context key that
// registry-edge uses to recognize render/status calls from the control plane.
func NewFederationKey() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("cloudmesh: read federation entropy: %w", err)
	}
	return FederationPrefix + hex.EncodeToString(buf), nil
}

// SignDeployWebhook computes the hex HMAC the deploy webhook receiver checks.
func SignDeployWebhook(secret string, body []byte) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyDeployWebhook validates a "sha256=<hex>" signature header value in
// constant time.
func VerifyDeployWebhook(secret, header string, body []byte) bool {
	got, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(header)), "sha256=")
	if !ok {
		return false
	}
	got = strings.TrimSpace(got)
	if got == "" {
		return false
	}
	want := SignDeployWebhook(secret, body)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}
