package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"

	"github.com/openshift-online/rosa-trusted-actions/internal/config"
	"github.com/openshift-online/rosa-trusted-actions/internal/ocm"
)

type mockCatalog struct {
	actions map[string]*Action
}

func (m *mockCatalog) GetAction(name string) (*Action, bool) {
	a, ok := m.actions[name]
	return a, ok
}

func newTestCatalog() *mockCatalog {
	return &mockCatalog{
		actions: map[string]*Action{
			"cluster-info": {
				Name:         "cluster-info",
				AllowedRoles: []string{"SREP", "ConfigurationAnomalyDetection", "ROSAAiAgent"},
			},
			"pod-restart": {
				Name:         "pod-restart",
				AllowedRoles: []string{"SREP"},
			},
		},
	}
}

func setupActionAuthzTest(t *testing.T, catalog ActionCatalog) *chi.Mux {
	t.Helper()
	logger := logrus.New()
	actionAuthz := NewActionAuthzMiddleware(catalog, logger)

	r := chi.NewRouter()
	r.Get("/", actionAuthz.CheckActionAccess(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("catalog"))
	})).ServeHTTP)
	r.Post("/{action}/run", actionAuthz.CheckActionAccess(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})).ServeHTTP)
	r.Get("/{action}", actionAuthz.CheckActionAccess(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP)
	return r
}

func TestActionAuthz(t *testing.T) {
	const cad = "ConfigurationAnomalyDetection"
	tests := []struct {
		name, method, path, role string
		want                     int
	}{
		{"SREPCanRunPodRestart", http.MethodPost, "/pod-restart/run", "SREP", http.StatusAccepted},
		{"CADCannotRunPodRestart", http.MethodPost, "/pod-restart/run", cad, http.StatusForbidden},
		{"CADCanRunClusterInfo", http.MethodPost, "/cluster-info/run", cad, http.StatusAccepted},
		{"UnknownAction_Returns404", http.MethodPost, "/nonexistent/run", "SREP", http.StatusNotFound},
		{"GETActionChecksRole", http.MethodGet, "/pod-restart", cad, http.StatusForbidden},
		{"GETActionAllowedWithRole", http.MethodGet, "/cluster-info", cad, http.StatusOK},
		{"NonActionEndpointPassesThrough", http.MethodGet, "/", "", http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := setupActionAuthzTest(t, newTestCatalog())
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
			if tc.role != "" {
				req = req.WithContext(SetRoleInContext(req.Context(), tc.role))
			}
			rr := httptest.NewRecorder()
			r.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("expected %d, got %d; body: %s", tc.want, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestRoleAuthzMiddleware_Grants(t *testing.T) {
	roles := []config.RoleMapping{
		{ID: "SREP", AMSResource: "BackplaneOsdSrepResource"},
		{ID: "ConfigurationAnomalyDetection", AMSResource: "BackplaneOsdCadResource"},
	}
	tests := []struct{ name, user, resource, wantRole string }{
		{"SREP", "srep-user", "BackplaneOsdSrepResource", "SREP"},
		{"CAD", "cad-service", "BackplaneOsdCadResource", "ConfigurationAnomalyDetection"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger := logrus.New()
			logger.SetLevel(logrus.DebugLevel)
			mockAuthz := &ocm.ConfigurableMockAuthorization{
				Permissions: map[string][]string{tc.user: {tc.resource}},
			}
			middleware := NewRoleAuthzMiddleware(roles, mockAuthz, logger)

			var capturedRole string
			handler := middleware.AuthorizeAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				capturedRole = GetRoleFromContext(r.Context())
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req = req.WithContext(SetCallerIdentityContext(req.Context(), &CallerIdentity{Username: tc.user}))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", rr.Code)
			}
			if capturedRole != tc.wantRole {
				t.Errorf("expected role %q, got %q", tc.wantRole, capturedRole)
			}
		})
	}
}

func TestRoleAuthzMiddleware_DeniesUnknownUser(t *testing.T) {
	logger := logrus.New()

	mockAuthz := &ocm.ConfigurableMockAuthorization{
		Permissions: map[string][]string{},
	}

	roles := []config.RoleMapping{
		{ID: "SREP", AMSResource: "BackplaneOsdSrepResource"},
	}

	middleware := NewRoleAuthzMiddleware(roles, mockAuthz, logger)

	handler := middleware.AuthorizeAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not be called")
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	ctx := SetCallerIdentityContext(req.Context(), &CallerIdentity{Username: "unknown-user"})
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rr.Code)
	}
}

func TestRoleAuthzMiddleware_NoIdentity_Returns401(t *testing.T) {
	logger := logrus.New()

	mockAuthz := &ocm.ConfigurableMockAuthorization{
		Permissions: map[string][]string{},
	}

	roles := []config.RoleMapping{
		{ID: "SREP", AMSResource: "BackplaneOsdSrepResource"},
	}

	middleware := NewRoleAuthzMiddleware(roles, mockAuthz, logger)

	handler := middleware.AuthorizeAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler should not be called")
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
}
