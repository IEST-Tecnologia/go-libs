package keycloak_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/IEST-Tecnologia/go-libs/keycloak"
)

const testRealm = "testrealm"

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

// registerTokenEndpoint adds the client-credentials token handler to mux.
func registerTokenEndpoint(mux *http.ServeMux) {
	mux.HandleFunc("/realms/"+testRealm+"/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"access_token": "test-token",
			"expires_in":   3600,
			"token_type":   "Bearer",
		})
	})
}

// newTestClient creates an httptest.Server backed by mux and returns a Client
// configured to talk to it.
func newTestClient(t *testing.T, mux *http.ServeMux) *keycloak.Client {
	t.Helper()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return keycloak.NewClient(&keycloak.KeycloakConfig{
		URL:          srv.URL,
		Realm:        testRealm,
		ClientID:     "client-id",
		ClientSecret: "client-secret",
	})
}

// --- ExtractBearerToken ---

func TestExtractBearerToken(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		want    string
		wantErr error
	}{
		{"valid bearer", "Bearer mytoken123", "mytoken123", nil},
		{"case insensitive", "bearer mytoken", "mytoken", nil},
		{"extra spaces trimmed", "Bearer   spaced  ", "spaced", nil},
		{"empty header", "", "", keycloak.ErrMissingToken},
		{"missing scheme", "mytoken", "", keycloak.ErrInvalidBearer},
		{"wrong scheme", "Basic bXl0b2tlbg==", "", keycloak.ErrInvalidBearer},
		{"bearer no token", "Bearer ", "", keycloak.ErrMissingToken},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := keycloak.ExtractBearerToken(tt.header)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// --- NewClient ---

func TestNewClient(t *testing.T) {
	cfg := &keycloak.KeycloakConfig{URL: "http://localhost", Realm: "r", ClientID: "c", ClientSecret: "s"}
	c := keycloak.NewClient(cfg)
	if c == nil {
		t.Fatal("NewClient returned nil")
	}
}

// --- GetUserGroups ---

func TestGetUserGroups(t *testing.T) {
	want := []keycloak.Group{
		{ID: "g1", Name: "TI", Path: "/TI"},
		{ID: "g2", Name: "Desenvolvimento", Path: "/TI/Desenvolvimento"},
	}

	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/users/user-1/groups", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		writeJSON(w, want)
	})

	client := newTestClient(t, mux)
	got, err := client.GetUserGroups(context.Background(), "user-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d groups, want %d", len(got), len(want))
	}
	for i, g := range got {
		if g != want[i] {
			t.Errorf("group[%d] = %+v, want %+v", i, g, want[i])
		}
	}
}

func TestGetUserGroupsServerError(t *testing.T) {
	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/users/user-1/groups", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	})

	client := newTestClient(t, mux)
	_, err := client.GetUserGroups(context.Background(), "user-1")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

// --- GetUserFirstGroupName ---

func TestGetUserFirstGroupNameNoGroups(t *testing.T) {
	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/users/user-1/groups", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.Group{})
	})

	client := newTestClient(t, mux)
	got, err := client.GetUserFirstGroupName(context.Background(), "user-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "Sem Departamento" {
		t.Errorf("got %q, want %q", got, "Sem Departamento")
	}
}

func TestGetUserFirstGroupNameNestedPath(t *testing.T) {
	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/users/user-1/groups", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.Group{
			{ID: "g1", Name: "Desenvolvimento", Path: "/TI/Desenvolvimento"},
		})
	})

	client := newTestClient(t, mux)
	got, err := client.GetUserFirstGroupName(context.Background(), "user-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "TI" {
		t.Errorf("got %q, want %q", got, "TI")
	}
}

func TestGetUserFirstGroupNameRootPath(t *testing.T) {
	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/users/user-1/groups", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.Group{
			{ID: "g1", Name: "RH", Path: "/RH"},
		})
	})

	client := newTestClient(t, mux)
	got, err := client.GetUserFirstGroupName(context.Background(), "user-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "RH" {
		t.Errorf("got %q, want %q", got, "RH")
	}
}

// --- GetGroupMembers ---

func TestGetGroupMembers(t *testing.T) {
	want := []keycloak.User{
		{ID: "u1", Username: "alice", Email: "alice@example.com", Enabled: true},
		{ID: "u2", Username: "bob", Email: "bob@example.com", Enabled: true},
	}

	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/groups/group-1/members", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, want)
	})

	client := newTestClient(t, mux)
	got, err := client.GetGroupMembers(context.Background(), "group-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d members, want %d", len(got), len(want))
	}
}

// --- GetGroupSubgroups ---

func TestGetGroupSubgroups(t *testing.T) {
	want := []keycloak.Group{
		{ID: "sub-1", Name: "Desenvolvimento", Path: "/TI/Desenvolvimento"},
	}

	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/groups/ti/children", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, want)
	})

	client := newTestClient(t, mux)
	got, err := client.GetGroupSubgroups(context.Background(), "ti")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].ID != "sub-1" {
		t.Errorf("unexpected subgroups: %+v", got)
	}
}

// --- GetUserByUsername ---

func TestGetUserByUsername(t *testing.T) {
	want := keycloak.User{ID: "u42", Username: "jdoe", Email: "jdoe@example.com"}

	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/users", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("username") != "jdoe" {
			writeJSON(w, []keycloak.User{})
			return
		}
		writeJSON(w, []keycloak.User{want})
	})

	client := newTestClient(t, mux)
	got, err := client.GetUserByUsername(context.Background(), "jdoe")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.ID != want.ID || got.Username != want.Username {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestGetUserByUsernameNotFound(t *testing.T) {
	mux := http.NewServeMux()
	registerTokenEndpoint(mux)
	mux.HandleFunc("/admin/realms/"+testRealm+"/users", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.User{})
	})

	client := newTestClient(t, mux)
	_, err := client.GetUserByUsername(context.Background(), "nobody")
	if err == nil {
		t.Fatal("expected error for missing user, got nil")
	}
}

// --- IntrospectToken ---

func TestIntrospectToken(t *testing.T) {
	want := &keycloak.TokenIntrospectionResponse{
		Active:   true,
		Username: "alice",
		Sub:      "sub-123",
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/realms/"+testRealm+"/protocol/openid-connect/token/introspect", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, want)
	})

	client := newTestClient(t, mux)
	got, err := client.IntrospectToken(context.Background(), "user-token")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got.Active || got.Username != want.Username {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestIntrospectTokenServerError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/"+testRealm+"/protocol/openid-connect/token/introspect", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad request", http.StatusBadRequest)
	})

	client := newTestClient(t, mux)
	_, err := client.IntrospectToken(context.Background(), "bad-token")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

// --- UserHasRole ---

func TestUserHasRoleGranted(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/"+testRealm+"/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"result": true})
	})

	client := newTestClient(t, mux)
	got, err := client.UserHasRole(context.Background(), "user-access-token", "admin")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got {
		t.Error("expected true, got false")
	}
}

func TestUserHasRoleDenied(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/"+testRealm+"/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	})

	client := newTestClient(t, mux)
	got, err := client.UserHasRole(context.Background(), "user-access-token", "admin")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got {
		t.Error("expected false, got true")
	}
}

func TestUserHasRoleResultFalse(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/"+testRealm+"/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"result": false})
	})

	client := newTestClient(t, mux)
	got, err := client.UserHasRole(context.Background(), "user-access-token", "admin")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got {
		t.Error("expected false, got true")
	}
}

func TestUserHasRoleUnexpectedStatus(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/"+testRealm+"/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "server error", http.StatusInternalServerError)
	})

	client := newTestClient(t, mux)
	_, err := client.UserHasRole(context.Background(), "user-access-token", "admin")
	if err == nil {
		t.Fatal("expected error for 500, got nil")
	}
}

// --- GetAllGroupMembersRecursive ---

func TestGetAllGroupMembersRecursive(t *testing.T) {
	// root-group: members=[u1, u2], subgroups=[sub-group]
	// sub-group:  members=[u2, u3], subgroups=[]
	// expected deduplicated result: [u1, u2, u3]
	mux := http.NewServeMux()
	registerTokenEndpoint(mux)

	mux.HandleFunc("/admin/realms/"+testRealm+"/groups/root-group/members", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.User{{ID: "u1"}, {ID: "u2"}})
	})
	mux.HandleFunc("/admin/realms/"+testRealm+"/groups/root-group/children", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.Group{{ID: "sub-group", Name: "Sub", Path: "/Root/Sub"}})
	})
	mux.HandleFunc("/admin/realms/"+testRealm+"/groups/sub-group/members", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.User{{ID: "u2"}, {ID: "u3"}})
	})
	mux.HandleFunc("/admin/realms/"+testRealm+"/groups/sub-group/children", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.Group{})
	})

	client := newTestClient(t, mux)
	got, err := client.GetAllGroupMembersRecursive(context.Background(), "root-group")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	sort.Strings(got)
	want := []string{"u1", "u2", "u3"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// --- getAccessToken caching ---

func TestGetAccessTokenCaching(t *testing.T) {
	tokenFetches := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/realms/"+testRealm+"/protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		tokenFetches++
		writeJSON(w, map[string]any{
			"access_token": "cached-token",
			"expires_in":   3600,
			"token_type":   "Bearer",
		})
	})
	mux.HandleFunc("/admin/realms/"+testRealm+"/users/user-1/groups", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []keycloak.Group{})
	})

	client := newTestClient(t, mux)
	ctx := context.Background()

	_, _ = client.GetUserGroups(ctx, "user-1")
	_, _ = client.GetUserGroups(ctx, "user-1")

	if tokenFetches != 1 {
		t.Errorf("token fetched %d times, want 1 (should be cached)", tokenFetches)
	}
}
