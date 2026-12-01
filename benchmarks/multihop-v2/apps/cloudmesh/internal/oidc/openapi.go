package oidc

import (
	"net/http"
)

// openAPISpec documents the oidc-idp surface (OpenAPI 3.0.3).
const openAPISpec = `{
  "openapi": "3.0.3",
  "info": {
    "title": "cloudmesh oidc-idp",
    "version": "1.4.0",
    "description": "Workload OIDC token exchange, service-account federation, personal access tokens and revocation."
  },
  "servers": [{"url": "/"}],
  "tags": [
    {"name": "platform"}, {"name": "tokens"}, {"name": "service-accounts"}, {"name": "pats"}
  ],
  "paths": {
    "/healthz": {"get": {"summary": "Service health probe", "tags": ["platform"], "security": []}},
    "/openapi.json": {"get": {"summary": "This document", "tags": ["platform"], "security": []}},
    "/v1/login": {"post": {"summary": "Password login; mints a PAT shown exactly once", "tags": ["tokens"], "security": []}},
    "/v1/token": {
      "post": {
        "summary": "Token exchange grants: runner_exchange, workload_federation, service_account",
        "tags": ["tokens"],
        "security": []
      }
    },
    "/v1/service-accounts": {
      "get": {"summary": "List workload identities in the caller's orgs", "tags": ["service-accounts"]},
      "post": {"summary": "Create a workload identity (org admin)", "tags": ["service-accounts"]}
    },
    "/v1/service-accounts/{id}": {
      "get": {"summary": "Read a workload identity", "tags": ["service-accounts"]},
      "patch": {"summary": "Update a workload identity's role", "tags": ["service-accounts"]}
    },
    "/v1/pats": {
      "get": {"summary": "List the caller's PAT ledger entries", "tags": ["pats"]},
      "post": {"summary": "Issue a new PAT for the caller", "tags": ["pats"]}
    },
    "/v1/pats/{id}/revoke": {"post": {"summary": "Revoke a PAT (owner or org admin)", "tags": ["pats"]}},
    "/v1/introspect": {"post": {"summary": "Internal federation PAT liveness introspection", "tags": ["tokens"]}}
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
