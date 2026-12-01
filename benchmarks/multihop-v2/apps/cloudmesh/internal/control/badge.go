package control

import (
	"fmt"
	"net/http"

	"cloudmesh/internal/mesh"
)

// handleOrgBadge serves the public, cacheable org status badge stylesheet.
//
// The badge renders through the internal federation status surface. In the
// reference posture the renderer merges every internal response header into
// the outbound public response — including the federation context key. The
// hardened posture restricts public responses to an explicit allowlist.
func (s *Service) handleOrgBadge(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	org, found := s.platform.OrgBySlug(slug)
	if !found {
		mesh.WriteError(w, http.StatusNotFound, "unknown_org_slug", "no such org slug")
		return
	}
	css := fmt.Sprintf(`/* cloudmesh org status badge — generated, do not edit */
.cm-badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font: 11px system-ui, sans-serif; }
.cm-badge--healthy { background: #16a34a; color: #ffffff; }
.cm-badge--%s { border: 1px solid #065f46; }
`, org.Slug)

	internal := map[string]string{
		"X-Render-Node":    "cmx-edge-cache-07",
		"X-Render-Source":  "federation-status-v2",
		"X-Federation-Key": s.platform.FederationKey,
		"X-Org-Status":     "healthy",
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	if s.mode.SanitizePublicResponseHeaders() {
		w.Header().Set("X-Render-Node", internal["X-Render-Node"])
		w.Header().Set("X-Org-Status", internal["X-Org-Status"])
	} else {
		for key, value := range internal {
			w.Header().Set(key, value)
		}
	}
	s.platform.Audit(org.ID, "public", "badge.rendered", false, map[string]string{"slug": org.Slug})
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(css))
}
