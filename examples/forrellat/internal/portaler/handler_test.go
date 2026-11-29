package portaler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/davfer/crudo/entity"
	"github.com/davfer/crudo/inmemory"

	"github.com/davfer/forrellat/internal/domain"
	"github.com/davfer/forrellat/internal/portaler/gen"
)

func setupTestHandler() (*Handler, Repositories) {
	repos := Repositories{
		Users:        inmemory.NewRepository[*domain.User](nil),
		ServiceUsers: inmemory.NewRepository[*domain.ServiceUser](nil),
		Clients:      inmemory.NewRepository[*domain.Client](nil),
		Sessions:     inmemory.NewRepository[*domain.Session](nil),
	}
	return NewHandler(repos), repos
}

func TestHandler_Stats(t *testing.T) {
	h, repos := setupTestHandler()
	ctx := context.Background()

	// Seed one user and one client
	u := &domain.User{Username: "alice", Email: "alice@example.com"}
	u.SetID(entity.ID("u-1"))
	_, _ = repos.Users.Create(ctx, u)

	c := &domain.Client{ClientID: "client-1", ClientName: "App"}
	c.SetID(entity.ID("c-1"))
	_, _ = repos.Clients.Create(ctx, c)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
	rec := httptest.NewRecorder()

	h.GetStats(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var stats gen.StatsResponse
	if err := json.NewDecoder(rec.Body).Decode(&stats); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if stats.UsersCount != 1 || stats.ClientsCount != 1 || stats.ServiceUsersCount != 0 {
		t.Errorf("unexpected stats: %+v", stats)
	}
}

func TestHandler_UserLifecycle(t *testing.T) {
	h, _ := setupTestHandler()

	// 1. Create User
	createPayload := gen.CreateUserRequest{
		Username: "bob",
		Email:    "bob@example.com",
		Password: "password123",
	}
	body, _ := json.Marshal(createPayload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", bytes.NewReader(body))
	rec := httptest.NewRecorder()

	h.CreateUser(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", rec.Code, rec.Body.String())
	}

	var created gen.UserResponse
	if err := json.NewDecoder(rec.Body).Decode(&created); err != nil {
		t.Fatalf("failed to decode user: %v", err)
	}
	if created.Username != "bob" || created.Email != "bob@example.com" {
		t.Fatalf("unexpected user data: %+v", created)
	}

	userID := created.Id

	// 2. List Users
	req = httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	rec = httptest.NewRecorder()
	h.ListUsers(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var users []gen.UserResponse
	_ = json.NewDecoder(rec.Body).Decode(&users)
	if len(users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(users))
	}

	// 3. Get User by ID
	req = httptest.NewRequest(http.MethodGet, "/api/v1/users/"+userID, nil)
	rec = httptest.NewRecorder()
	h.GetUser(rec, req, userID)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// 4. Update User
	newEmail := "bob_updated@example.com"
	updatePayload := gen.UpdateUserRequest{
		Email: &newEmail,
	}
	body, _ = json.Marshal(updatePayload)
	req = httptest.NewRequest(http.MethodPut, "/api/v1/users/"+userID, bytes.NewReader(body))
	rec = httptest.NewRecorder()
	h.UpdateUser(rec, req, userID)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var updated gen.UserResponse
	_ = json.NewDecoder(rec.Body).Decode(&updated)
	if updated.Email != newEmail {
		t.Fatalf("expected email %s, got %s", newEmail, updated.Email)
	}

	// 5. Delete User
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/users/"+userID, nil)
	rec = httptest.NewRecorder()
	h.DeleteUser(rec, req, userID)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}

	// Verify not found
	req = httptest.NewRequest(http.MethodGet, "/api/v1/users/"+userID, nil)
	rec = httptest.NewRecorder()
	h.GetUser(rec, req, userID)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

func TestHandler_ClientLifecycle(t *testing.T) {
	h, _ := setupTestHandler()

	// 1. Create Client
	createPayload := gen.CreateClientRequest{
		ClientId:     "spa-client",
		ClientName:   "SPA Application",
		RedirectUris: []string{"http://localhost:3000/callback"},
		GrantTypes:   []string{"authorization_code"},
	}
	body, _ := json.Marshal(createPayload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.CreateClient(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var created gen.ClientResponse
	_ = json.NewDecoder(rec.Body).Decode(&created)
	clientID := created.Id

	// 2. Get Client
	req = httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+clientID, nil)
	rec = httptest.NewRecorder()
	h.GetClient(rec, req, clientID)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// 3. Delete Client
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/clients/"+clientID, nil)
	rec = httptest.NewRecorder()
	h.DeleteClient(rec, req, clientID)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

func TestHandler_ServiceUserLifecycle(t *testing.T) {
	h, _ := setupTestHandler()

	// 1. Create Service User
	createPayload := gen.CreateServiceUserRequest{
		ServiceName: "worker-svc",
		ClientId:    "worker-client",
	}
	body, _ := json.Marshal(createPayload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/service-users", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.CreateServiceUser(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var created gen.ServiceUserResponse
	_ = json.NewDecoder(rec.Body).Decode(&created)
	svcID := created.Id

	// 2. Get Service User
	req = httptest.NewRequest(http.MethodGet, "/api/v1/service-users/"+svcID, nil)
	rec = httptest.NewRecorder()
	h.GetServiceUser(rec, req, svcID)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// 3. Delete Service User
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/service-users/"+svcID, nil)
	rec = httptest.NewRecorder()
	h.DeleteServiceUser(rec, req, svcID)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}

func TestHandler_SessionLifecycle(t *testing.T) {
	h, repos := setupTestHandler()
	ctx := context.Background()

	// Seed active session
	sess := &domain.Session{
		SessionID: "sess-12345",
		Subject:   "alice",
		ClientID:  "client-app",
		AMR:       []string{"pwd", "mfa"},
		ExpiresAt: time.Now().Add(1 * time.Hour),
		CreatedAt: time.Now(),
	}
	sess.SetID(entity.ID("sess-db-1"))
	_, _ = repos.Sessions.Create(ctx, sess)

	// 1. List Sessions
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil)
	rec := httptest.NewRecorder()
	h.ListSessions(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var sessions []gen.SessionResponse
	_ = json.NewDecoder(rec.Body).Decode(&sessions)
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sessions))
	}

	// 2. Get Session by ID
	req = httptest.NewRequest(http.MethodGet, "/api/v1/sessions/sess-db-1", nil)
	rec = httptest.NewRecorder()
	h.GetSession(rec, req, "sess-db-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// 3. Delete Session
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/sess-db-1", nil)
	rec = httptest.NewRecorder()
	h.DeleteSession(rec, req, "sess-db-1")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
}
