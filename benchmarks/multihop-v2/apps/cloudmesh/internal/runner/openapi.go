package runner

import (
	"net/http"
)

// openAPISpec documents the runner-hub surface (OpenAPI 3.0.3).
const openAPISpec = `{
  "openapi": "3.0.3",
  "info": {
    "title": "cloudmesh runner-hub",
    "version": "1.4.0",
    "description": "Shared build runner console, multi-tenant runner event stream (SSE) and artifact custody desk."
  },
  "servers": [{"url": "/"}],
  "tags": [
    {"name": "platform"}, {"name": "builds"}, {"name": "stream"}, {"name": "custody"}
  ],
  "paths": {
    "/healthz": {"get": {"summary": "Service health probe", "tags": ["platform"], "security": []}},
    "/openapi.json": {"get": {"summary": "This document", "tags": ["platform"], "security": []}},
    "/v1/builds": {"get": {"summary": "List builds on the shared runner console", "tags": ["builds"]}},
    "/v1/builds/{id}": {"get": {"summary": "Read a build", "tags": ["builds"]}},
    "/v1/builds/{id}/preview": {"get": {"summary": "Read the build preview console with the workload exchange grant", "tags": ["builds"]}},
    "/v1/stream": {"get": {"summary": "Subscribe to the shared runner event stream (text/event-stream)", "tags": ["stream"]}},
    "/v1/custody/{handle}": {"get": {"summary": "Resolve a custody record and mint its bearer claim", "tags": ["custody"]}}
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
