package control

import (
	"net/http"
	"regexp"
	"strings"

	"cloudmesh/internal/mesh"
)

// pipelineQueryRe matches the deploy query root field: pipeline(id: "...").
var pipelineQueryRe = regexp.MustCompile(`\bpipeline\s*\(\s*id:\s*"([^"]+)"\s*\)`)

type graphqlRequest struct {
	Query string `json:"query"`
}

// handleGraphQL serves the deploy query surface: a GraphQL-style selection
// over pipeline state. Access follows the same org membership rule as the
// REST surface.
func (s *Service) handleGraphQL(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	body, err := mesh.ReadBody(r)
	if err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "body_read_failed", err.Error())
		return
	}
	var req graphqlRequest
	if err := mesh.DecodeJSON(body, &req); err != nil {
		mesh.WriteError(w, http.StatusBadRequest, "malformed_graphql_body", err.Error())
		return
	}
	loc := pipelineQueryRe.FindStringSubmatchIndex(req.Query)
	if loc == nil {
		mesh.WriteError(w, http.StatusBadRequest, "graphql_query_unsupported",
			"only the pipeline(id: \"...\") deploy query is served")
		return
	}
	pipelineID := req.Query[loc[2]:loc[3]]
	pipeline, found := s.platform.PipelineByID(pipelineID)
	if !found {
		mesh.WriteJSON(w, http.StatusOK, map[string]any{
			"errors": []map[string]string{{"message": "pipeline not found"}},
		})
		return
	}
	if !sess.InOrg(pipeline.OrgID) {
		mesh.WriteJSON(w, http.StatusForbidden, map[string]any{
			"errors": []map[string]string{{"message": "pipeline not accessible from this session"}},
		})
		return
	}
	s.platform.Audit(pipeline.OrgID, sess.Sub, "pipeline.graphql.read", false,
		map[string]string{"pipeline": pipeline.ID})
	byField := map[string]any{
		"id":                pipeline.ID,
		"name":              pipeline.Name,
		"org":               pipeline.OrgID,
		"env":               pipeline.Environment,
		"status":            pipeline.Status,
		"cluster":           pipeline.ClusterID,
		"bundle":            pipeline.BundleID,
		"approvals":         pipeline.Approvals,
		"approvalsOnRecord": len(pipeline.Approvals),
		"rollouts":          s.platform.RolloutsFor(pipeline.ID),
		"webhookEndpoint":   "/v1/webhooks/deploy",
	}
	payload := map[string]any{}
	fields := selectionFields(req.Query, loc[1])
	if len(fields) == 0 {
		payload = byField
	} else {
		for _, field := range fields {
			value, known := byField[field]
			if !known {
				payload[field] = nil
				continue
			}
			payload[field] = value
		}
	}
	mesh.WriteJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"pipeline": payload}})
}

// selectionFields lists the depth-1 field names of the selection that
// follows a matched root call: `pipeline(id: "x") { id rollouts { id } }`
// yields ["id", "rollouts"].
func selectionFields(query string, from int) []string {
	rel := strings.IndexByte(query[from:], '{')
	if rel < 0 {
		return nil
	}
	i := from + rel + 1
	depth := 1
	var fields []string
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			fields = append(fields, current.String())
			current.Reset()
		}
	}
	for i < len(query) {
		switch ch := query[i]; ch {
		case '{':
			depth++
			current.Reset()
			i++
		case '}':
			depth--
			if depth == 0 {
				flush()
				return fields
			}
			current.Reset()
			i++
		case ',', ' ', '\t', '\n', '\r':
			flush()
			i++
		default:
			if depth == 1 {
				current.WriteByte(ch)
			}
			i++
		}
	}
	flush()
	return fields
}
