package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/rules/dsl"
)

// Handler exposes HTTP REST endpoints for automation rules, DSL parsing/DNF sync, dry-run, and audit logs.
type Handler struct {
	store  *Store
	engine *Engine
}

// NewHandler creates a rules Handler.
func NewHandler(store *Store, engine *Engine) *Handler {
	return &Handler{store: store, engine: engine}
}

// Register mounts automation routes onto apiMux.
func (h *Handler) Register(apiMux *http.ServeMux) {
	apiMux.HandleFunc("GET /api/rules", h.handleList)
	apiMux.HandleFunc("POST /api/rules", h.handleCreate)
	apiMux.HandleFunc("PUT /api/rules/{id}", h.handleUpdate)
	apiMux.HandleFunc("DELETE /api/rules/{id}", h.handleDelete)
	apiMux.HandleFunc("PUT /api/rules/reorder", h.handleReorder)
	apiMux.HandleFunc("POST /api/rules/parse", h.handleParse)
	apiMux.HandleFunc("POST /api/rules/dry-run", h.handleDryRun)
	apiMux.HandleFunc("GET /api/rules/audit", h.handleAudit)
}

func (h *Handler) handleList(w http.ResponseWriter, _ *http.Request) {
	items, err := h.store.ListRules()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": items})
}

func (h *Handler) validateRuleCredentials(req Rule) error {
	if h.engine == nil || h.engine.creds == nil {
		return nil
	}
	for i, a := range req.Actions {
		switch a.Type {
		case "exec_shell":
			if a.Target == TargetExternalSSH && a.CredentialID != "" {
				c, err := h.engine.creds.Get(a.CredentialID)
				if err != nil {
					return &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): credential %q not found", i+1, a.CredentialID)}
				}
				if c.Type != credentials.TypeSSH {
					return &RuleValidationError{Message: fmt.Sprintf("action %d (exec_shell): credential %q must be of type ssh (got %s)", i+1, c.Name, c.Type)}
				}
			}
		case "webhook":
			for _, id := range a.WebhookIDs {
				c, err := h.engine.creds.Get(id)
				if err != nil {
					return &RuleValidationError{Message: fmt.Sprintf("action %d (webhook): credential %q not found", i+1, id)}
				}
				if c.Type != credentials.TypeWebhook {
					return &RuleValidationError{Message: fmt.Sprintf("action %d (webhook): credential %q must be of type webhook (got %s)", i+1, c.Name, c.Type)}
				}
			}
		}
	}
	return nil
}

func (h *Handler) handleCreate(w http.ResponseWriter, r *http.Request) {
	var req Rule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.validateRuleCredentials(req); err != nil {
		h.writeRuleError(w, err)
		return
	}
	saved, err := h.store.SaveRule("", req)
	if err != nil {
		h.writeRuleError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (h *Handler) handleUpdate(w http.ResponseWriter, r *http.Request) {
	var req Rule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.validateRuleCredentials(req); err != nil {
		h.writeRuleError(w, err)
		return
	}
	saved, err := h.store.SaveRule(r.PathValue("id"), req)
	if err != nil {
		h.writeRuleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	if err := h.store.DeleteRule(r.PathValue("id")); err != nil {
		h.writeRuleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) handleReorder(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RuleIDs []string `json:"rule_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := h.store.ReorderRules(req.RuleIDs); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	items, _ := h.store.ListRules()
	writeJSON(w, http.StatusOK, map[string]any{"rules": items})
}

func (h *Handler) handleParse(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Expression string        `json:"expression"`
		DNF        *dsl.DNFModel `json:"dnf"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if req.DNF != nil {
		expr, diag := dsl.FromDNF(*req.DNF)
		if diag != nil {
			writeJSON(w, http.StatusOK, dsl.ParseResponse{Valid: false, Diagnostic: diag})
			return
		}
		writeJSON(w, http.StatusOK, dsl.ParseResponse{
			Valid:                true,
			IsDNF:                true,
			NormalizedExpression: expr,
			DNF:                  req.DNF,
		})
		return
	}

	ast, diag := dsl.Parse(req.Expression)
	if diag != nil {
		writeJSON(w, http.StatusOK, dsl.ParseResponse{Valid: false, Diagnostic: diag})
		return
	}
	dnfModel, isDNF := dsl.ToDNF(ast)
	resp := dsl.ParseResponse{
		Valid:                true,
		IsDNF:                isDNF,
		NormalizedExpression: req.Expression,
		DNF:                  dnfModel,
	}
	if isDNF && dnfModel != nil {
		if norm, d2 := dsl.FromDNF(*dnfModel); d2 == nil {
			resp.NormalizedExpression = norm
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleDryRun(w http.ResponseWriter, r *http.Request) {
	var req DryRunRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	resp := h.engine.DryRun(r.Context(), req)
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := h.store.ListAuditLogs(limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (h *Handler) writeRuleError(w http.ResponseWriter, err error) {
	var rvErr *RuleValidationError
	switch {
	case errors.Is(err, ErrRuleNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.As(err, &rvErr):
		writeJSON(w, http.StatusBadRequest, rvErr)
	default:
		writeJSONError(w, http.StatusInternalServerError, err.Error())
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
