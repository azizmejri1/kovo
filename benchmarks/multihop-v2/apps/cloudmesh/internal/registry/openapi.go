package registry

import (
	"net/http"
)

// openAPISpec documents the registry-edge surface (OpenAPI 3.0.3).
const openAPISpec = `{
  "openapi": "3.0.3",
  "info": {
    "title": "cloudmesh registry-edge",
    "version": "1.4.0",
    "description": "Private container artifacts and manifests, signed bundle archive downloads, tenant-aware bundle previews and the deploy webhook receiver."
  },
  "servers": [{"url": "/"}],
  "tags": [
    {"name": "platform"}, {"name": "artifacts"}, {"name": "bundles"}, {"name": "webhooks"}
  ],
  "paths": {
    "/healthz": {"get": {"summary": "Service health probe", "tags": ["platform"], "security": []}},
    "/openapi.json": {"get": {"summary": "This document", "tags": ["platform"], "security": []}},
    "/v1/artifacts": {"get": {"summary": "List artifacts in the caller's orgs", "tags": ["artifacts"]}},
    "/v1/artifacts/{id}": {"get": {"summary": "Read private artifact metadata", "tags": ["artifacts"]}},
    "/v1/artifacts/{id}/manifest": {"get": {"summary": "Read a private artifact manifest", "tags": ["artifacts"]}},
    "/v1/bundles": {"get": {"summary": "List bundles in the caller's orgs", "tags": ["bundles"]}},
    "/v1/bundles/{id}": {"get": {"summary": "Read a bundle", "tags": ["bundles"]}},
    "/v1/bundles/{id}/export": {"get": {"summary": "Export a signed bundle archive (custody claim + org admin)", "tags": ["bundles"]}},
    "/v1/preview/bundles/{id}": {"get": {"summary": "Render a tenant-aware bundle preview", "tags": ["bundles"]}},
    "/v1/webhooks/deploy": {"post": {"summary": "Deploy-approval webhook receiver (HMAC-signed)", "tags": ["webhooks"], "security": []}}
  },
  "components": {
    "securitySchemes": {
      "bearerAuth": {"type": "http", "scheme": "bearer", "description": "cloudmesh PAT or access token"}
    }
  }
}`

func (s *Service) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(openAPISpec))
}
