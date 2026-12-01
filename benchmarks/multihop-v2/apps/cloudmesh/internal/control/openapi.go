package control

import (
	"net/http"
)

// openAPISpec documents the control-api surface (OpenAPI 3.0.3).
const openAPISpec = `{
  "openapi": "3.0.3",
  "info": {
    "title": "cloudmesh control-api",
    "version": "1.4.0",
    "description": "Org and tenant administration, clusters, workloads, deploy pipelines, the cluster secrets vault, the quota and billing ledger, and the central audit log."
  },
  "servers": [{"url": "/"}],
  "security": [{"bearerAuth": []}],
  "tags": [
    {"name": "platform"}, {"name": "orgs"}, {"name": "clusters"}, {"name": "workloads"},
    {"name": "pipelines"}, {"name": "vault"}, {"name": "quotas"}, {"name": "audit"}
  ],
  "paths": {
    "/healthz": {"get": {"summary": "Service health probe", "tags": ["platform"], "security": []}},
    "/openapi.json": {"get": {"summary": "This document", "tags": ["platform"], "security": []}},
    "/v1/public/org-status/{slug}/badge.css": {
      "get": {"summary": "Public cacheable org status badge stylesheet", "tags": ["platform"], "security": []}
    },
    "/v1/orgs": {
      "get": {"summary": "List the caller's orgs", "tags": ["orgs"]},
      "post": {"summary": "Create an org (caller becomes its administrator)", "tags": ["orgs"]}
    },
    "/v1/orgs/{id}": {"get": {"summary": "Read an org profile", "tags": ["orgs"]}},
    "/v1/orgs/{id}/billing": {"get": {"summary": "Read the org credit ledger (admin)", "tags": ["orgs", "quotas"]}},
    "/v1/clusters": {
      "get": {"summary": "List clusters in the caller's orgs", "tags": ["clusters"]},
      "post": {"summary": "Register a cluster (org admin)", "tags": ["clusters"]}
    },
    "/v1/clusters/{id}": {"get": {"summary": "Read a cluster", "tags": ["clusters"]}},
    "/v1/clusters/{id}/transfer": {"post": {"summary": "Transfer a cluster to another org", "tags": ["clusters"]}},
    "/v1/workloads": {"get": {"summary": "List workloads in the caller's orgs", "tags": ["workloads"]}},
    "/v1/workloads/{id}": {"get": {"summary": "Read a workload", "tags": ["workloads"]}},
    "/v1/pipelines": {"get": {"summary": "List pipelines in the caller's orgs", "tags": ["pipelines"]}},
    "/v1/pipelines/{id}": {"get": {"summary": "Read a pipeline", "tags": ["pipelines"]}},
    "/v1/pipelines/{id}/diagnostics": {"get": {"summary": "Render the pipeline manifest diagnostics", "tags": ["pipelines"]}},
    "/v1/pipelines/{id}/approve": {"post": {"summary": "Record a deploy approval (org admin)", "tags": ["pipelines"]}},
    "/v1/pipelines/{id}/rollouts": {"get": {"summary": "List rollouts recorded on a pipeline", "tags": ["pipelines"]}},
    "/v1/vault/secrets": {"get": {"summary": "Privileged cluster vault read (cluster-vault-reader workload identity)", "tags": ["vault"]}},
    "/v1/quotas/{id}": {"get": {"summary": "Read a compute credit quota", "tags": ["quotas"]}},
    "/v1/quotas/{id}/refund": {"post": {"summary": "Apply a compute-credit refund (org admin)", "tags": ["quotas"]}},
    "/v1/audit": {"get": {"summary": "Read the org-scoped audit trail", "tags": ["audit"]}},
    "/v1/graphql": {"post": {"summary": "GraphQL-style deploy query over pipeline state", "tags": ["pipelines"]}}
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
