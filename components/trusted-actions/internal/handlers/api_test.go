package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	. "github.com/onsi/gomega"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/auth"
	"github.com/openshift-online/rosa-trusted-actions/internal/catalog"
	"github.com/openshift-online/rosa-trusted-actions/internal/middleware"
	"github.com/openshift-online/rosa-trusted-actions/internal/models"
	"github.com/openshift-online/rosa-trusted-actions/internal/openapi"
	"github.com/openshift-online/rosa-trusted-actions/internal/store"
)

// fakeNotifier records Notify calls for assertions.
type fakeNotifier struct {
	mu    sync.Mutex
	calls int
}

func (f *fakeNotifier) Notify() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
}

func (f *fakeNotifier) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newTestHandler(t *testing.T) *APIHandler {
	t.Helper()
	s, err := store.NewSQLiteStore(context.Background(), ":memory:", logrus.New())
	if err != nil {
		t.Fatalf("failed to create test store: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("failed to close test store: %v", err)
		}
	})
	return NewAPIHandler(logrus.New(), catalog.New(), s, &fakeNotifier{})
}

func withRole(req *http.Request, role string) *http.Request {
	return req.WithContext(auth.SetRoleInContext(req.Context(), role))
}

func TestAPIHandler_Catalog(t *testing.T) {
	handler := newTestHandler(t)

	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/", nil), "SREP")
	w := httptest.NewRecorder()

	handler.Catalog(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	var body openapi.TrustedActionCatalog
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	// SREP has access to every currently registered action.
	want := len(catalog.New().All())

	if body.Total != want {
		t.Errorf("Expected %d actions, got %d", want, body.Total)
	}

	if len(body.Items) != want {
		t.Errorf("Expected %d items, got %d", want, len(body.Items))
	}
}

func TestAPIHandler_CatalogFiltersByRole(t *testing.T) {
	handler := newTestHandler(t)
	for _, tc := range []struct {
		role string
		want int
	}{
		{"ConfigurationAnomalyDetection", http.StatusOK},
		{"SREP", http.StatusOK},
		{"", http.StatusForbidden},
	} {
		t.Run(tc.role, func(t *testing.T) {
			req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/", nil), tc.role)
			w := httptest.NewRecorder()
			handler.Catalog(w, req)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
			if tc.want != http.StatusOK {
				return
			}
			var got openapi.TrustedActionCatalog
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Total != len(got.Items) {
				t.Fatalf("total = %d, items = %d", got.Total, len(got.Items))
			}
			want := map[string]bool{}
			for _, def := range handler.catalog.All() {
				if auth.CanRunAction(tc.role, def.AllowedRoles) {
					want[def.Name] = true
				}
			}
			seen := map[string]bool{}
			for _, item := range got.Items {
				if !want[item.Name] || seen[item.Name] {
					t.Fatalf("unexpected or duplicate action %q for %s", item.Name, tc.role)
				}
				seen[item.Name] = true
			}
			if len(seen) != len(want) {
				t.Fatalf("listed %d of %d permitted actions for %s: %v", len(seen), len(want), tc.role, seen)
			}
		})
	}
}

func TestAPIHandler_Describe(t *testing.T) {
	handler := newTestHandler(t)

	req := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/get", nil)
	w := httptest.NewRecorder()

	handler.Describe(w, req, "get")

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	var action openapi.TrustedAction
	if err := json.Unmarshal(w.Body.Bytes(), &action); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	if action.Name != "get" {
		t.Errorf("Expected action name 'get', got %s", action.Name)
	}

	if action.Type != openapi.Read {
		t.Errorf("Expected action type 'read', got %s", action.Type)
	}
}

func TestWriteActionsRejectDryRun(t *testing.T) {
	for _, action := range []string{"rollout-restart", "delete", "aws-reboot"} {
		t.Run(action, func(t *testing.T) {
			handler := newTestHandler(t)
			req := httptest.NewRequestWithContext(t.Context(), "POST", "/", strings.NewReader(`{"audit_reference_link":"test", "dry_run":true}`))
			w := httptest.NewRecorder()
			handler.CreateExecution(w, req, action)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "does not support dry run") {
				t.Fatalf("unexpected response: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAPIHandler_CreateExecution(t *testing.T) {
	handler := newTestHandler(t)
	const incidentURL = "https://example.pagerduty.com/incidents/PABC123"

	requestBody := `{
		"target_cluster": "test-cluster",
		"audit_reference_link": "` + incidentURL + `",
		"params": {"namespace": "default"},
		"dry_run": true
	}`

	req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.CreateExecution(w, req, "get")

	if w.Code != http.StatusAccepted {
		t.Errorf("Expected status 202, got %d", w.Code)
	}

	var execution openapi.Execution
	if err := json.Unmarshal(w.Body.Bytes(), &execution); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	if execution.Action != "get" {
		t.Errorf("Expected action 'get', got %s", execution.Action)
	}

	if execution.Status != openapi.ExecutionStatusPending {
		t.Errorf("Expected status 'pending', got %s", execution.Status)
	}

	if execution.TargetCluster != "test-cluster" {
		t.Errorf("Expected target cluster 'test-cluster', got %s", execution.TargetCluster)
	}
	if execution.AuditReferenceLink == nil || *execution.AuditReferenceLink != incidentURL {
		t.Errorf("audit reference did not round-trip: %s", w.Body.String())
	}
}

func TestAPIHandler_CreateExecution_RequiresAuditReferenceLink(t *testing.T) {
	for name, body := range map[string]string{
		"missing": `{"target_cluster":"test-cluster"}`,
		"blank":   `{"target_cluster":"test-cluster","audit_reference_link":"  "}`,
		"legacy":  `{"target_cluster":"test-cluster","jira":"ROSAENG-1234"}`,
	} {
		t.Run(name, func(t *testing.T) {
			handler := newTestHandler(t)
			req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(body))
			w := httptest.NewRecorder()
			handler.CreateExecution(w, req, "get")

			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "audit_reference_link is required") {
				t.Errorf("expected missing audit reference error, got %d: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAPIHandler_CreateExecution_NotifiesWorker(t *testing.T) {
	handler := newTestHandler(t)
	notifier, ok := handler.notifier.(*fakeNotifier)
	if !ok {
		t.Fatalf("expected notifier to be *fakeNotifier, got %T", handler.notifier)
	}

	requestBody := `{"target_cluster": "test-cluster", "audit_reference_link": "ROSAENG-1234"}`
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.CreateExecution(w, req, "get")

	if w.Code != http.StatusAccepted {
		t.Fatalf("Expected status 202, got %d", w.Code)
	}
	if got := notifier.callCount(); got != 1 {
		t.Errorf("Notify calls: got %d, want 1", got)
	}
}

func TestAPIHandler_CreateExecution_DoesNotNotifyOnStoreError(t *testing.T) {
	s, err := store.NewSQLiteStore(context.Background(), ":memory:", logrus.New())
	if err != nil {
		t.Fatalf("failed to create test store: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("failed to close test store: %v", err)
	}
	notifier := &fakeNotifier{}
	handler := NewAPIHandler(logrus.New(), catalog.New(), s, notifier)

	requestBody := `{"target_cluster": "test-cluster", "audit_reference_link": "ROSAENG-1234"}`
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.CreateExecution(w, req, "get")

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("Expected status 500, got %d", w.Code)
	}
	if got := notifier.callCount(); got != 0 {
		t.Errorf("Notify calls: got %d, want 0", got)
	}
}

func TestAPIHandler_CreateExecution_InvalidJSON(t *testing.T) {
	handler := newTestHandler(t)

	requestBody := `{"invalid": json}`

	req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.CreateExecution(w, req, "get")

	if w.Code != http.StatusBadRequest {
		t.Errorf("Expected status 400, got %d", w.Code)
	}

	var errorResp openapi.Error
	if err := json.Unmarshal(w.Body.Bytes(), &errorResp); err != nil {
		t.Fatalf("Failed to parse error response: %v", err)
	}

	if errorResp.Kind != openapi.ErrorKindError {
		t.Errorf("Expected error kind 'Error', got %s", errorResp.Kind)
	}
}

func TestAPIHandler_GetExecution_NotFound(t *testing.T) {
	handler := newTestHandler(t)

	id := uuid.New()
	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs/"+id.String(), nil), "SREP")
	w := httptest.NewRecorder()

	handler.GetExecution(w, req, id)

	if w.Code != http.StatusNotFound {
		t.Errorf("Expected status 404, got %d", w.Code)
	}
}

func TestAPIHandler_GetExecution_Found(t *testing.T) {
	handler := newTestHandler(t)

	requestBody := `{
		"target_cluster": "test-cluster",
		"audit_reference_link": "ROSAENG-1234"
	}`
	createReq := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(requestBody))
	createReq.Header.Set("Content-Type", "application/json")
	createW := httptest.NewRecorder()
	handler.CreateExecution(createW, createReq, "get")

	if createW.Code != http.StatusAccepted {
		t.Fatalf("CreateExecution: expected status 202, got %d", createW.Code)
	}

	var created openapi.Execution
	if err := json.Unmarshal(createW.Body.Bytes(), &created); err != nil {
		t.Fatalf("Failed to parse create response: %v", err)
	}

	getReq := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs/"+created.Id.String(), nil), "SREP")
	getW := httptest.NewRecorder()
	handler.GetExecution(getW, getReq, created.Id)

	if getW.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", getW.Code)
	}

	var got openapi.Execution
	if err := json.Unmarshal(getW.Body.Bytes(), &got); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	if got.Id != created.Id {
		t.Errorf("Expected ID %s, got %s", created.Id, got.Id)
	}
	if got.Action != "get" {
		t.Errorf("Expected action 'get', got %s", got.Action)
	}
}

func TestAPIHandler_GetExecutionOutput_NotFound(t *testing.T) {
	handler := newTestHandler(t)

	id := uuid.New()
	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs/"+id.String()+"/output", nil), "SREP")
	w := httptest.NewRecorder()

	handler.GetExecutionOutput(w, req, id)

	if w.Code != http.StatusNotFound {
		t.Errorf("Expected status 404, got %d", w.Code)
	}
}

func TestAPIHandler_GetExecutionOutput_Found(t *testing.T) {
	g := NewWithT(t)
	handler := newTestHandler(t)

	requestBody := `{
		"target_cluster": "test-cluster",
		"audit_reference_link": "ROSAENG-1234"
	}`
	createReq := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(requestBody))
	createReq.Header.Set("Content-Type", "application/json")
	createW := httptest.NewRecorder()
	handler.CreateExecution(createW, createReq, "get")
	g.Expect(createW.Code).To(Equal(http.StatusAccepted))

	var created openapi.Execution
	err := json.Unmarshal(createW.Body.Bytes(), &created)
	g.Expect(err).ToNot(HaveOccurred())

	message := "execution logs"
	resources := []map[string]interface{}{
		{
			"name":     "object1",
			"data":     "some data",
			"some-key": "some value",
		},
		{
			"name":   "object2",
			"data":   "some other data",
			"secret": "can't say",
		},
	}
	err = handler.store.UpdateExecutionWithResult(context.Background(), created.Id, "succeeded", "", nil, &models.ExecutionOutput{
		Message:   message,
		Resources: resources,
	})
	g.Expect(err).ToNot(HaveOccurred())

	getOutputReq := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs/"+created.Id.String()+"/output", nil), "SREP")
	getOutputW := httptest.NewRecorder()
	handler.GetExecutionOutput(getOutputW, getOutputReq, created.Id)
	g.Expect(getOutputW.Code).To(Equal(http.StatusOK))

	var got openapi.ExecutionOutput
	err = json.Unmarshal(getOutputW.Body.Bytes(), &got)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(got.Message).To(Equal(message))
	g.Expect(got.Resources).To(Equal(resources))
}

func TestAPIHandler_ExecutionAccessByAction(t *testing.T) {
	handler := newTestHandler(t)
	created := map[string][]*models.Execution{}
	for i, action := range []string{"get", "logs", "get", "aws-terminate", "removed-action"} {
		exec := models.ExecutionFromRequest(action, openapi.ExecutionRequest{
			TargetCluster: "cluster", AuditReferenceLink: "OHSS-123",
		}, "another-user")
		exec.CreatedAt = time.Now().UTC().Add(time.Duration(i) * time.Second)
		exec.UpdatedAt = exec.CreatedAt
		if err := handler.store.CreateExecution(t.Context(), exec); err != nil {
			t.Fatal(err)
		}
		if err := handler.store.UpdateExecutionWithResult(t.Context(), exec.ID, "succeeded", "", nil,
			&models.ExecutionOutput{Message: "private " + action}); err != nil {
			t.Fatal(err)
		}
		created[action] = append(created[action], exec)
	}

	for _, tc := range []struct {
		role, action string
		want         int
	}{
		{"ConfigurationAnomalyDetection", "get", http.StatusOK},
		{"ConfigurationAnomalyDetection", "logs", http.StatusNotFound},
		{"ConfigurationAnomalyDetection", "aws-terminate", http.StatusNotFound},
		{"SREP", "logs", http.StatusOK},
		{"SREP", "removed-action", http.StatusNotFound},
		{"", "get", http.StatusNotFound},
	} {
		t.Run(tc.role+"/"+tc.action, func(t *testing.T) {
			id := created[tc.action][0].ID
			base := "/api/v0/trusted-actions/runs/" + id.String()
			for _, endpoint := range []string{"metadata", "output"} {
				t.Run(endpoint, func(t *testing.T) {
					path := base
					if endpoint == "output" {
						path += "/output"
					}
					req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", path, nil), tc.role)
					w := httptest.NewRecorder()
					if endpoint == "output" {
						handler.GetExecutionOutput(w, req, id)
					} else {
						handler.GetExecution(w, req, id)
					}
					if w.Code != tc.want {
						t.Fatalf("status = %d, want %d: %s", w.Code, tc.want, w.Body.String())
					}
					if tc.want == http.StatusOK {
						if endpoint == "output" && !strings.Contains(w.Body.String(), "private "+tc.action) {
							t.Fatalf("missing output: %s", w.Body.String())
						}
						if endpoint == "metadata" && !strings.Contains(w.Body.String(), "another-user") {
							t.Fatalf("missing creator: %s", w.Body.String())
						}
					} else if strings.Contains(w.Body.String(), "private ") || strings.Contains(w.Body.String(), "another-user") {
						t.Fatalf("denied response exposed execution: %s", w.Body.String())
					}
				})
			}
		})
	}

	list := func(role string, params openapi.ListExecutionsParams) openapi.ExecutionList {
		t.Helper()
		req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs", nil), role)
		w := httptest.NewRecorder()
		handler.ListExecutions(w, req, params)
		if w.Code != http.StatusOK {
			t.Fatalf("list status = %d: %s", w.Code, w.Body.String())
		}
		var result openapi.ExecutionList
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	limit, page := 1, 1
	first := list("ConfigurationAnomalyDetection", openapi.ListExecutionsParams{Limit: &limit, Page: &page})
	if first.Total != 2 || len(first.Items) != 1 || first.Items[0].Action != "get" || !first.HasMore {
		t.Fatalf("first authorized page: %+v", first)
	}
	page = 2
	second := list("ConfigurationAnomalyDetection", openapi.ListExecutionsParams{Limit: &limit, Page: &page})
	if second.Total != 2 || len(second.Items) != 1 || second.Items[0].Action != "get" || second.HasMore {
		t.Fatalf("second authorized page: %+v", second)
	}
	disallowed := "logs"
	filtered := list("ConfigurationAnomalyDetection", openapi.ListExecutionsParams{Action: &disallowed})
	if filtered.Total != 0 || len(filtered.Items) != 0 {
		t.Fatalf("disallowed action filter exposed runs: %+v", filtered)
	}
	srep := list("SREP", openapi.ListExecutionsParams{})
	if srep.Total != 4 {
		t.Fatalf("SREP total = %d, want 4", srep.Total)
	}
}

func TestAPIHandler_ExecutionReadAuditsCarryAction(t *testing.T) {
	handler := newTestHandler(t)
	exec := models.ExecutionFromRequest("logs", openapi.ExecutionRequest{
		TargetCluster: "cluster", AuditReferenceLink: "OHSS-123",
	}, "another-user")
	if err := handler.store.CreateExecution(t.Context(), exec); err != nil {
		t.Fatal(err)
	}
	path := "/api/v0/trusted-actions/runs/" + exec.ID.String()
	audited := middleware.NewAuditLogger(handler.store, logrus.New())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.GetExecution(w, r, exec.ID)
	}))
	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", path, nil), "ConfigurationAnomalyDetection")
	w := httptest.NewRecorder()
	audited.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("denied execution status = %d", w.Code)
	}
	allowed := "get"
	result, err := handler.store.ListAuditEntries(t.Context(), store.AuditFilter{AllowedActions: []string{allowed}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != 0 {
		t.Fatalf("denied read audit visible to CAD: %+v", result)
	}
	result, err = handler.store.ListAuditEntries(t.Context(), store.AuditFilter{AllowedActions: []string{"logs"}})
	if err != nil || result.Total != 1 || result.Items[0].Action == nil || *result.Items[0].Action != "logs" {
		t.Fatalf("read audit missing stored action: %+v, err %v", result, err)
	}
}

func TestAPIHandler_ListExecutions_Empty(t *testing.T) {
	handler := newTestHandler(t)

	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs", nil), "SREP")
	w := httptest.NewRecorder()

	handler.ListExecutions(w, req, openapi.ListExecutionsParams{})

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	var list openapi.ExecutionList
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	if list.Total != 0 {
		t.Errorf("Expected total 0, got %d", list.Total)
	}
	if len(list.Items) != 0 {
		t.Errorf("Expected 0 items, got %d", len(list.Items))
	}
}

func TestAPIHandler_ListExecutions_WithResults(t *testing.T) {
	handler := newTestHandler(t)

	for _, cluster := range []string{"cluster-1", "cluster-2"} {
		body := `{"target_cluster": "` + cluster + `", "audit_reference_link": "ROSAENG-1234"}`
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.CreateExecution(w, req, "get")
		if w.Code != http.StatusAccepted {
			t.Fatalf("CreateExecution for %s: expected 202, got %d", cluster, w.Code)
		}
	}

	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs", nil), "SREP")
	w := httptest.NewRecorder()
	handler.ListExecutions(w, req, openapi.ListExecutionsParams{})

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	var list openapi.ExecutionList
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	if list.Total != 2 {
		t.Errorf("Expected total 2, got %d", list.Total)
	}
	if len(list.Items) != 2 {
		t.Errorf("Expected 2 items, got %d", len(list.Items))
	}
}

func TestAPIHandler_ListExecutions_Pagination(t *testing.T) {
	handler := newTestHandler(t)

	for i := 0; i < 3; i++ {
		body := `{"target_cluster": "cluster", "audit_reference_link": "ROSAENG-1234"}`
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.CreateExecution(w, req, "get")
		if w.Code != http.StatusAccepted {
			t.Fatalf("CreateExecution[%d]: expected 202, got %d", i, w.Code)
		}
	}

	limit := 2
	page1 := 1
	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs?limit=2&page=1", nil), "SREP")
	w := httptest.NewRecorder()
	handler.ListExecutions(w, req, openapi.ListExecutionsParams{Limit: &limit, Page: &page1})

	if w.Code != http.StatusOK {
		t.Fatalf("Page 1: expected 200, got %d", w.Code)
	}

	var list1 openapi.ExecutionList
	if err := json.Unmarshal(w.Body.Bytes(), &list1); err != nil {
		t.Fatalf("Failed to parse page 1: %v", err)
	}
	if list1.Total != 3 {
		t.Errorf("Page 1 Total: got %d, want 3", list1.Total)
	}
	if len(list1.Items) != 2 {
		t.Errorf("Page 1 Items: got %d, want 2", len(list1.Items))
	}
	if list1.Page != 1 {
		t.Errorf("Page 1 Page: got %d, want 1", list1.Page)
	}
	if !list1.HasMore {
		t.Error("Page 1 HasMore: got false, want true")
	}

	page2 := 2
	req2 := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs?limit=2&page=2", nil), "SREP")
	w2 := httptest.NewRecorder()
	handler.ListExecutions(w2, req2, openapi.ListExecutionsParams{Limit: &limit, Page: &page2})

	if w2.Code != http.StatusOK {
		t.Fatalf("Page 2: expected 200, got %d", w2.Code)
	}

	var list2 openapi.ExecutionList
	if err := json.Unmarshal(w2.Body.Bytes(), &list2); err != nil {
		t.Fatalf("Failed to parse page 2: %v", err)
	}
	if list2.Total != 3 {
		t.Errorf("Page 2 Total: got %d, want 3", list2.Total)
	}
	if len(list2.Items) != 1 {
		t.Errorf("Page 2 Items: got %d, want 1", len(list2.Items))
	}
	if list2.Page != 2 {
		t.Errorf("Page 2 Page: got %d, want 2", list2.Page)
	}
	if list2.HasMore {
		t.Error("Page 2 HasMore: got true, want false")
	}
}

func TestAPIHandler_ListExecutions_PageWithoutLimit(t *testing.T) {
	handler := newTestHandler(t)

	// Create 3 executions
	for i := 0; i < 3; i++ {
		body := `{"target_cluster": "cluster", "audit_reference_link": "ROSAENG-1234"}`
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/api/v0/trusted-actions/get/run", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.CreateExecution(w, req, "get")
		if w.Code != http.StatusAccepted {
			t.Fatalf("CreateExecution[%d]: expected 202, got %d", i, w.Code)
		}
	}

	// Request page 1 without limit (should use default 20, return all 3 items)
	page1 := 1
	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs?page=1", nil), "SREP")
	w := httptest.NewRecorder()
	handler.ListExecutions(w, req, openapi.ListExecutionsParams{Page: &page1})

	if w.Code != http.StatusOK {
		t.Fatalf("Page 1: expected 200, got %d", w.Code)
	}

	var list openapi.ExecutionList
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("Failed to parse page 1: %v", err)
	}
	if list.Total != 3 {
		t.Errorf("Page 1 Total: got %d, want 3", list.Total)
	}
	if len(list.Items) != 3 {
		t.Errorf("Page 1 Items: got %d, want 3", len(list.Items))
	}
	if list.Limit != 20 {
		t.Errorf("Page 1 Limit: got %d, want 20 (default)", list.Limit)
	}
	if list.Page != 1 {
		t.Errorf("Page 1 Page: got %d, want 1", list.Page)
	}
}

func TestAPIHandler_ListExecutions_InvalidPage(t *testing.T) {
	handler := newTestHandler(t)

	// Test page < 1
	page0 := 0
	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs?page=0", nil), "SREP")
	w := httptest.NewRecorder()
	handler.ListExecutions(w, req, openapi.ListExecutionsParams{Page: &page0})

	if w.Code != http.StatusBadRequest {
		t.Errorf("Page 0: expected 400, got %d", w.Code)
	}

	// Test page overflow (large page * limit would overflow int)
	largeLimit := 100
	largePage := 25000000 // 25M * 100 = 2.5B > maxint32
	req2 := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs?page=25000000&limit=100", nil), "SREP")
	w2 := httptest.NewRecorder()
	handler.ListExecutions(w2, req2, openapi.ListExecutionsParams{Page: &largePage, Limit: &largeLimit})

	if w2.Code != http.StatusBadRequest {
		t.Errorf("Large page: expected 400, got %d", w2.Code)
	}
}

func TestAPIHandler_ListAuditEntries_Empty(t *testing.T) {
	handler := newTestHandler(t)

	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/audit", nil), "SREP")
	w := httptest.NewRecorder()

	handler.ListAuditEntries(w, req, openapi.ListAuditEntriesParams{})

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	var list openapi.AuditList
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("Failed to parse response: %v", err)
	}

	if list.Total != 0 {
		t.Errorf("Expected total 0, got %d", list.Total)
	}
}

func TestAPIHandler_AuditAccessByAction(t *testing.T) {
	handler := newTestHandler(t)
	allowedIDs := map[uuid.UUID]bool{}
	for _, entry := range []struct {
		action, path string
		generic      bool
	}{
		{"get", "/api/v0/trusted-actions/get/run", false},
		{"logs", "/api/v0/trusted-actions/logs/run", false},
		{"", "/api/v0/trusted-actions/runs/secret-execution-id/output", false},
		{"", "/api/v0/trusted-actions/runs/missing-id", false},
		{"", "/api/v0/trusted-actions/audit", false},
		{"", "/api/v0/trusted-actions/audit", true},
	} {
		a := &models.AuditEntry{
			ID: uuid.New(), Timestamp: time.Now().UTC(), Method: "GET",
			Path: entry.path, Username: "another-user", StatusCode: http.StatusOK, Generic: entry.generic,
		}
		if entry.action != "" {
			a.Action = &entry.action
		}
		if err := handler.store.CreateAuditEntry(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		if entry.action == "get" || entry.generic {
			allowedIDs[a.ID] = true
		}
	}
	req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/audit", nil), "ConfigurationAnomalyDetection")
	w := httptest.NewRecorder()
	handler.ListAuditEntries(w, req, openapi.ListAuditEntriesParams{})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var list openapi.AuditList
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 2 || len(list.Items) != 2 {
		t.Fatalf("visible audit entries = %d (%d items), want 2", list.Total, len(list.Items))
	}
	for _, item := range list.Items {
		if !allowedIDs[item.Id] {
			t.Fatalf("leaked audit row: %+v", item)
		}
		delete(allowedIDs, item.Id)
	}
	if len(allowedIDs) != 0 {
		t.Fatalf("missing permitted audit rows: %v", allowedIDs)
	}
	logs := "logs"
	w = httptest.NewRecorder()
	handler.ListAuditEntries(w, req, openapi.ListAuditEntriesParams{Action: &logs})
	if w.Code != http.StatusOK {
		t.Fatalf("filtered status = %d: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 0 {
		t.Fatalf("disallowed action filter total = %d", list.Total)
	}
}

func TestAPIHandler_OnlyActionIndependentRequestsMarkGenericAudit(t *testing.T) {
	for _, endpoint := range []struct {
		name, path string
		call       func(*APIHandler, http.ResponseWriter, *http.Request)
	}{
		{"catalog", "/", func(h *APIHandler, w http.ResponseWriter, r *http.Request) { h.Catalog(w, r) }},
		{"runs", "/runs", func(h *APIHandler, w http.ResponseWriter, r *http.Request) {
			h.ListExecutions(w, r, openapi.ListExecutionsParams{})
		}},
		{"audit", "/audit", func(h *APIHandler, w http.ResponseWriter, r *http.Request) {
			h.ListAuditEntries(w, r, openapi.ListAuditEntriesParams{})
		}},
	} {
		t.Run(endpoint.name, func(t *testing.T) {
			h := newTestHandler(t)
			path := "/api/v0/trusted-actions" + endpoint.path
			audited := middleware.NewAuditLogger(h.store, logrus.New())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				endpoint.call(h, w, r)
			}))
			req := withRole(httptest.NewRequestWithContext(t.Context(), "GET", path, nil), "SREP")
			w := httptest.NewRecorder()
			audited.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", w.Code, w.Body.String())
			}
			id := uuid.New()
			readPath := "/api/v0/trusted-actions/runs/" + id.String()
			missing := middleware.NewAuditLogger(h.store, logrus.New())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.GetExecution(w, r, id)
			}))
			req = withRole(httptest.NewRequestWithContext(t.Context(), "GET", readPath, nil), "SREP")
			w = httptest.NewRecorder()
			missing.ServeHTTP(w, req)
			if w.Code != http.StatusNotFound {
				t.Fatalf("missing execution status = %d", w.Code)
			}
			visible, err := h.store.ListAuditEntries(t.Context(), store.AuditFilter{AllowedActions: []string{"get"}})
			if err != nil || visible.Total != 1 || !visible.Items[0].Generic || visible.Items[0].Path != path {
				t.Fatalf("visible audits = %+v, error = %v", visible, err)
			}
			all, err := h.store.ListAuditEntries(t.Context(), store.AuditFilter{})
			if err != nil || all.Total != 2 {
				t.Fatalf("recorded audits = %+v, error = %v", all, err)
			}
		})
	}
}

func TestAPIHandler_List_InvalidSince(t *testing.T) {
	for _, since := range []string{"-24h", "0h", "999999999999d"} {
		t.Run(since, func(t *testing.T) {
			handler := newTestHandler(t)

			w := httptest.NewRecorder()
			handler.ListExecutions(w, withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/runs", nil), "SREP"),
				openapi.ListExecutionsParams{Since: &since})
			if w.Code != http.StatusBadRequest {
				t.Errorf("runs: expected status 400, got %d", w.Code)
			}

			w = httptest.NewRecorder()
			handler.ListAuditEntries(w, withRole(httptest.NewRequestWithContext(t.Context(), "GET", "/api/v0/trusted-actions/audit", nil), "SREP"),
				openapi.ListAuditEntriesParams{Since: &since})
			if w.Code != http.StatusBadRequest {
				t.Errorf("audit: expected status 400, got %d", w.Code)
			}
		})
	}
}
