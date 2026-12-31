package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/go-chi/render"
	"github.com/oapi-codegen/runtime/types"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/auth"
	"github.com/openshift-online/rosa-trusted-actions/internal/catalog"
	"github.com/openshift-online/rosa-trusted-actions/internal/middleware"
	"github.com/openshift-online/rosa-trusted-actions/internal/models"
	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
	"github.com/openshift-online/rosa-trusted-actions/internal/store"
	"github.com/openshift-online/rosa-trusted-actions/internal/timefilter"
)

// ExecutionNotifier is notified when a new execution is ready to be
// dequeued, so a worker can wake immediately instead of waiting for its next
// poll. Implemented by worker.Pool; declared here to keep handlers decoupled
// from the internal/worker package.
type ExecutionNotifier interface {
	Notify()
}

// APIHandler implements the generated ServerInterface
type APIHandler struct {
	logger        *logrus.Logger
	ActionCatalog auth.ActionCatalog
	catalog       *catalog.Catalog
	store         store.Store
	notifier      ExecutionNotifier
}

// NewAPIHandler creates a new API handler
func NewAPIHandler(logger *logrus.Logger, c *catalog.Catalog, s store.Store, notifier ExecutionNotifier) *APIHandler {
	return &APIHandler{
		logger:        logger,
		ActionCatalog: c,
		catalog:       c,
		store:         s,
		notifier:      notifier,
	}
}

// Ensure APIHandler implements ServerInterface
var _ openapi.ServerInterface = (*APIHandler)(nil)

// Catalog implements GET /
// List actions permitted by the caller's resolved role.
func (h *APIHandler) Catalog(w http.ResponseWriter, r *http.Request) {
	h.logger.Info("Listing trusted actions catalog")

	role := auth.GetRoleFromContext(r.Context())
	if role == "" {
		h.respondError(w, r, http.StatusForbidden, "Access denied", nil)
		return
	}
	h.markGenericAudit(r)
	all := h.catalog.All()
	items := make([]openapi.TrustedActionSummary, 0, len(all))
	for _, a := range all {
		if auth.CanRunAction(role, a.AllowedRoles) {
			items = append(items, a.ToOpenAPISummary())
		}
	}

	render.JSON(w, r, openapi.TrustedActionCatalog{
		Total: len(items),
		Items: items,
	})
}

// Describe implements GET /{action}
// Get detailed description of a specific action
func (h *APIHandler) Describe(w http.ResponseWriter, r *http.Request, action string) {
	h.logger.WithField("action", action).Info("Describing trusted action")

	def, ok := h.catalog.Get(action)
	if !ok {
		h.respondError(w, r, http.StatusNotFound, "Unknown action", fmt.Errorf("action %q not found in catalog", action))
		return
	}

	render.JSON(w, r, def.ToOpenAPIDetail())
}

// CreateExecution implements POST /{action}/run
// Execute a Trusted Action against a target cluster.
// The request is persisted as a pending execution and the response returns
// immediately; a background worker pool (internal/worker) dequeues and runs
// it asynchronously. Poll GET /runs/{id} for status.
func (h *APIHandler) CreateExecution(w http.ResponseWriter, r *http.Request, action string) {
	h.logger.WithField("action", action).Info("Creating execution for trusted action")

	def, ok := h.catalog.Get(action)
	if !ok {
		h.respondError(w, r, http.StatusNotFound, "Unknown action", fmt.Errorf("action %q not found in catalog", action))
		return
	}

	var req openapi.ExecutionRequest
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		h.respondError(w, r, http.StatusBadRequest, "Invalid request body", err)
		return
	}
	// The worker doesn't implement previews. Never enqueue a write as a dry run.
	if def.Type == openapi.Write && req.DryRun != nil && *req.DryRun {
		h.respondError(w, r, http.StatusBadRequest, "write action does not support dry run", nil)
		return
	}
	if strings.TrimSpace(req.AuditReferenceLink) == "" {
		h.respondError(w, r, http.StatusBadRequest, "audit_reference_link is required", nil)
		return
	}

	identity := auth.GetCallerIdentityFromContext(r.Context())
	username := ""
	if identity != nil {
		username = identity.Username
	}

	exec := models.ExecutionFromRequest(action, req, username)

	if err := h.store.CreateExecution(r.Context(), exec); err != nil {
		h.respondError(w, r, http.StatusInternalServerError, "Failed to create execution", err)
		return
	}

	h.notifier.Notify()

	if ac := middleware.GetAuditContext(r.Context()); ac != nil {
		ac.ExecutionID = exec.ID.String()
		ac.TargetCluster = exec.TargetCluster
		if exec.AuditReferenceLink != nil {
			ac.AuditReferenceLink = *exec.AuditReferenceLink
		}
		if exec.ApprovalState != nil {
			ac.ApprovalState = *exec.ApprovalState
		}
	}

	result := exec.ToOpenAPI()
	result.UnderscoreLinks = &openapi.ExecutionLinks{
		Self: openapi.HALLink{
			Href:   path.Join(path.Dir(path.Dir(r.URL.Path)), "runs", exec.ID.String()),
			Method: "GET",
		},
	}

	w.WriteHeader(http.StatusAccepted)
	render.JSON(w, r, result)
}

// ListAuditEntries implements GET /audit
// List API call audit log entries visible to this role.
func (h *APIHandler) ListAuditEntries(w http.ResponseWriter, r *http.Request, params openapi.ListAuditEntriesParams) {
	h.logger.Info("Listing audit entries")

	role := auth.GetRoleFromContext(r.Context())
	if role == "" {
		h.respondError(w, r, http.StatusForbidden, "Access denied", nil)
		return
	}
	h.markGenericAudit(r)
	filter := store.AuditFilter{
		Action:         params.Action,
		Target:         params.Target,
		AllowedActions: h.allowedActions(role),
	}

	filter.Operator = params.Operator
	filter.Method = stringPtr(params.Method)
	filter.ApprovalState = stringPtr(params.ApprovalState)

	var ok bool
	if filter.Limit, filter.Offset, filter.Since, ok = h.pageFilter(w, r, params.Limit, params.Page, params.Since, 50); !ok {
		return
	}

	result, err := h.store.ListAuditEntries(r.Context(), filter)
	if err != nil {
		h.respondError(w, r, http.StatusInternalServerError, "Failed to list audit entries", err)
		return
	}

	items := make([]openapi.AuditEntry, 0, len(result.Items))
	for _, entry := range result.Items {
		items = append(items, entry.ToOpenAPI())
	}

	page := result.Offset/result.Limit + 1
	render.JSON(w, r, openapi.AuditList{
		Kind:    openapi.AuditListKindAuditList,
		Total:   result.Total,
		Page:    page,
		Limit:   result.Limit,
		HasMore: result.Offset+len(items) < result.Total,
		Items:   items,
	})
}

// ListExecutions implements GET /runs
// List executions of actions permitted by the caller's role.
func (h *APIHandler) ListExecutions(w http.ResponseWriter, r *http.Request, params openapi.ListExecutionsParams) {
	h.logger.Info("Listing executions")

	role := auth.GetRoleFromContext(r.Context())
	if role == "" {
		h.respondError(w, r, http.StatusForbidden, "Access denied", nil)
		return
	}
	h.markGenericAudit(r)
	filter := store.ExecutionFilter{
		Action:         params.Action,
		Target:         params.Target,
		AllowedActions: h.allowedActions(role),
	}

	filter.Operator = params.Operator
	filter.Status = stringPtr(params.Status)
	filter.Scope = stringPtr(params.Scope)
	filter.Type = stringPtr(params.Type)
	filter.ApprovalState = stringPtr(params.ApprovalState)
	if params.DryRun != nil {
		b := *params.DryRun == openapi.ListExecutionsParamsDryRunTrue
		filter.DryRun = &b
	}
	if params.Force != nil {
		b := *params.Force == openapi.ListExecutionsParamsForceTrue
		filter.Force = &b
	}

	var ok bool
	if filter.Limit, filter.Offset, filter.Since, ok = h.pageFilter(w, r, params.Limit, params.Page, params.Since, 20); !ok {
		return
	}

	result, err := h.store.ListExecutions(r.Context(), filter)
	if err != nil {
		h.respondError(w, r, http.StatusInternalServerError, "Failed to list executions", err)
		return
	}

	items := make([]openapi.Execution, 0, len(result.Items))
	for _, exec := range result.Items {
		items = append(items, exec.ToOpenAPI())
	}

	page := result.Offset/result.Limit + 1
	render.JSON(w, r, openapi.ExecutionList{
		Items:   items,
		Total:   result.Total,
		Page:    page,
		Limit:   result.Limit,
		HasMore: result.Offset+len(items) < result.Total,
	})
}

// GetExecution implements GET /runs/{id}
// Retrieve execution details
func (h *APIHandler) GetExecution(w http.ResponseWriter, r *http.Request, id types.UUID) {
	h.logger.WithField("execution_id", id).Info("Getting execution details")

	exec, err := h.store.GetExecution(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.respondError(w, r, http.StatusNotFound, "Execution not found", err)
			return
		}
		h.respondError(w, r, http.StatusInternalServerError, "Failed to get execution", err)
		return
	}

	h.auditExecution(r, exec)
	if !h.canRunAction(auth.GetRoleFromContext(r.Context()), exec.Action) {
		h.respondError(w, r, http.StatusNotFound, "Execution not found", nil)
		return
	}

	result := exec.ToOpenAPI()

	result.UnderscoreLinks = &openapi.ExecutionLinks{
		Self: openapi.HALLink{
			Href:   r.URL.Path,
			Method: "GET",
		},
	}

	{
		_, err := h.store.GetExecutionOutput(r.Context(), id)
		if err == nil {
			result.UnderscoreLinks.Output = &openapi.HALLink{
				Href:   path.Join(r.URL.Path, "output"),
				Method: "GET",
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			h.logger.WithError(err).Warn("checking output existence")
		}
	}

	render.JSON(w, r, result)
}

// GetExecutionOutput implements GET /runs/{exec_id}/output
// Retrieve execution output
func (h *APIHandler) GetExecutionOutput(w http.ResponseWriter, r *http.Request, execId types.UUID) {
	h.logger.WithField("execution_id", execId).Info("Getting execution output")

	exec, err := h.store.GetExecution(r.Context(), execId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.respondError(w, r, http.StatusNotFound, "Output not found", nil)
			return
		}
		h.respondError(w, r, http.StatusInternalServerError, "Failed to get execution", err)
		return
	}
	h.auditExecution(r, exec)
	if !h.canRunAction(auth.GetRoleFromContext(r.Context()), exec.Action) {
		h.respondError(w, r, http.StatusNotFound, "Output not found", nil)
		return
	}

	output, err := h.store.GetExecutionOutput(r.Context(), execId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.respondError(w, r, http.StatusNotFound, "Output not found", err)
			return
		}
		h.respondError(w, r, http.StatusInternalServerError, "Failed to get output", err)
		return
	}

	result := output.ToOpenAPI()

	result.UnderscoreLinks = &openapi.ExecutionOutputLinks{
		Self: openapi.HALLink{
			Href:   r.URL.Path,
			Method: "GET",
		},
		Execution: openapi.HALLink{
			Href:   path.Dir(r.URL.Path),
			Method: "GET",
		},
	}

	render.JSON(w, r, result)
}

// Helper functions

func (h *APIHandler) markGenericAudit(r *http.Request) {
	if ac := middleware.GetAuditContext(r.Context()); ac != nil {
		ac.Generic = true
	}
}

func (h *APIHandler) canRunAction(role, action string) bool {
	def, ok := h.catalog.Get(action)
	return ok && auth.CanRunAction(role, def.AllowedRoles)
}

func (h *APIHandler) allowedActions(role string) []string {
	all := h.catalog.All()
	allowed := make([]string, 0, len(all))
	for _, def := range all {
		if auth.CanRunAction(role, def.AllowedRoles) {
			allowed = append(allowed, def.Name)
		}
	}
	return allowed
}

func (h *APIHandler) auditExecution(r *http.Request, exec *models.Execution) {
	if ac := middleware.GetAuditContext(r.Context()); ac != nil {
		ac.Action = exec.Action
		ac.ExecutionID = exec.ID.String()
	}
}

func stringPtr[T ~string](v *T) *string {
	if v == nil {
		return nil
	}
	s := string(*v)
	return &s
}

// pageFilter resolves the list limit (defaultLimit when unset), the offset of
// the requested 1-based page, and the since filter. It responds with 400 and
// reports false when the page or since parameter is invalid.
func (h *APIHandler) pageFilter(w http.ResponseWriter, r *http.Request, limitParam, pageParam *int, sinceParam *string, defaultLimit int) (limit, offset int, since *time.Time, ok bool) {
	limit = defaultLimit
	if limitParam != nil {
		limit = *limitParam
	}
	if pageParam != nil {
		page := *pageParam
		if page < 1 {
			h.respondError(w, r, http.StatusBadRequest, "Invalid page parameter", fmt.Errorf("page must be >= 1, got %d", page))
			return 0, 0, nil, false
		}
		if page > 1 {
			// Check for overflow: (page-1) * limit
			if page-1 > (1<<31-1)/limit {
				h.respondError(w, r, http.StatusBadRequest, "Invalid page parameter", fmt.Errorf("page %d too large", page))
				return 0, 0, nil, false
			}
			offset = (page - 1) * limit
		}
	}
	if sinceParam != nil {
		t, err := timefilter.ParseSince(*sinceParam)
		if err != nil {
			h.respondError(w, r, http.StatusBadRequest, "Invalid since parameter", err)
			return 0, 0, nil, false
		}
		since = t
	}
	return limit, offset, since, true
}

func (h *APIHandler) respondError(w http.ResponseWriter, r *http.Request, status int, message string, err error) {
	h.logger.WithError(err).Error(message)

	errorResp := openapi.Error{
		Kind:   openapi.ErrorKindError,
		Code:   fmt.Sprintf("HTTP_%d", status),
		Reason: message,
	}

	w.WriteHeader(status)
	render.JSON(w, r, errorResp)
}
