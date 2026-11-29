package portaler

import (
	"encoding/json"
	"context"
	"net/http"
	"time"

	"github.com/davfer/crudo"
	"github.com/davfer/crudo/entity"
	"github.com/davfer/go-specification"
	"golang.org/x/crypto/bcrypt"

	"github.com/davfer/forrellat/internal/domain"
	"github.com/davfer/forrellat/internal/portaler/gen"
)

// Repositories encapsulates the crudo.Repository interfaces required by Portaler Admin API.
type Repositories struct {
	Users        crudo.Repository[*domain.User]
	ServiceUsers crudo.Repository[*domain.ServiceUser]
	Clients      crudo.Repository[*domain.Client]
	Sessions     crudo.Repository[*domain.Session]
}

// Handler implements gen.ServerInterface backed by crudo.Repository instances.
type Handler struct {
	repos Repositories
}

// NewHandler initializes a new Portaler Admin API handler.
func NewHandler(repos Repositories) *Handler {
	return &Handler{
		repos: repos,
	}
}

var _ gen.ServerInterface = (*Handler)(nil)

// ============================================================================
// Overview / Stats
// ============================================================================

func (h *Handler) GetStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, _ := h.repos.Users.ReadAll(ctx)
	clients, _ := h.repos.Clients.ReadAll(ctx)
	serviceUsers, _ := h.repos.ServiceUsers.ReadAll(ctx)
	sessions, _ := h.repos.Sessions.ReadAll(ctx)

	resp := gen.StatsResponse{
		UsersCount:        len(users),
		ClientsCount:      len(clients),
		ServiceUsersCount: len(serviceUsers),
		SessionsCount:     len(sessions),
	}
	respondJSON(w, http.StatusOK, resp)
}

// ============================================================================
// Users
// ============================================================================

func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := h.repos.Users.ReadAll(ctx)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	result := make([]gen.UserResponse, 0, len(users))
	for _, u := range users {
		result = append(result, toUserResponse(u))
	}
	respondJSON(w, http.StatusOK, result)
}

func (h *Handler) CreateUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req gen.CreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	if req.Username == "" || req.Email == "" || req.Password == "" {
		respondError(w, http.StatusBadRequest, "validation_error", "username, email, and password are required")
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "hash_error", "failed to hash password")
		return
	}

	now := time.Now().UTC()
	user := &domain.User{
		Username:     req.Username,
		Email:        req.Email,
		PasswordHash: string(hashedPassword),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if req.Name != nil {
		user.Name = *req.Name
	}

	created, err := h.repos.Users.Create(ctx, user)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	respondJSON(w, http.StatusCreated, toUserResponse(created))
}

func (h *Handler) GetUser(w http.ResponseWriter, r *http.Request, id string) {
	user, err := h.findUser(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	respondJSON(w, http.StatusOK, toUserResponse(user))
}

func (h *Handler) UpdateUser(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	user, err := h.findUser(ctx, id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}

	var req gen.UpdateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	if req.Username != nil && *req.Username != "" {
		user.Username = *req.Username
	}
	if req.Email != nil && *req.Email != "" {
		user.Email = *req.Email
	}
	if req.Name != nil {
		user.Name = *req.Name
	}
	if req.Password != nil && *req.Password != "" {
		hashed, err := bcrypt.GenerateFromPassword([]byte(*req.Password), bcrypt.DefaultCost)
		if err != nil {
			respondError(w, http.StatusInternalServerError, "hash_error", "failed to hash password")
			return
		}
		user.PasswordHash = string(hashed)
	}
	user.UpdatedAt = time.Now().UTC()

	if err := h.repos.Users.Update(ctx, user); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	respondJSON(w, http.StatusOK, toUserResponse(user))
}

func (h *Handler) DeleteUser(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	user, err := h.findUser(ctx, id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}

	if err := h.repos.Users.Delete(ctx, user); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) findUser(ctx context.Context, id string) (*domain.User, error) {
	u, err := h.repos.Users.Read(ctx, entity.NewIDFromString(id))
	if err == nil && u != nil {
		return u, nil
	}
	// Try username
	return h.repos.Users.MatchOne(ctx, specification.Attr{
		Name:       "username",
		Value:      id,
		Comparison: specification.ComparisonEq,
	})
}

// ============================================================================
// Clients (OAuth 2.0 / OIDC)
// ============================================================================

func (h *Handler) ListClients(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clients, err := h.repos.Clients.ReadAll(ctx)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	result := make([]gen.ClientResponse, 0, len(clients))
	for _, c := range clients {
		result = append(result, toClientResponse(c))
	}
	respondJSON(w, http.StatusOK, result)
}

func (h *Handler) CreateClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req gen.CreateClientRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	if req.ClientId == "" || req.ClientName == "" || len(req.RedirectUris) == 0 {
		respondError(w, http.StatusBadRequest, "validation_error", "client_id, client_name, and redirect_uris are required")
		return
	}

	now := time.Now().UTC()
	client := &domain.Client{
		ClientID:          req.ClientId,
		ClientName:        req.ClientName,
		RedirectURIs:      req.RedirectUris,
		AllowedGrantTypes: req.GrantTypes,
		RequirePKCE:       true,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if req.ClientSecret != nil {
		client.ClientSecret = *req.ClientSecret
	}
	if req.PkceRequired != nil {
		client.RequirePKCE = *req.PkceRequired
	}
	if req.Scopes != nil {
		client.AllowedScopes = *req.Scopes
	}

	created, err := h.repos.Clients.Create(ctx, client)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	respondJSON(w, http.StatusCreated, toClientResponse(created))
}

func (h *Handler) GetClient(w http.ResponseWriter, r *http.Request, id string) {
	client, err := h.findClient(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "client not found")
		return
	}
	respondJSON(w, http.StatusOK, toClientResponse(client))
}

func (h *Handler) UpdateClient(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	client, err := h.findClient(ctx, id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "client not found")
		return
	}

	var req gen.UpdateClientRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	if req.ClientName != nil {
		client.ClientName = *req.ClientName
	}
	if req.ClientSecret != nil {
		client.ClientSecret = *req.ClientSecret
	}
	if req.RedirectUris != nil {
		client.RedirectURIs = *req.RedirectUris
	}
	if req.GrantTypes != nil {
		client.AllowedGrantTypes = *req.GrantTypes
	}
	if req.Scopes != nil {
		client.AllowedScopes = *req.Scopes
	}
	if req.PkceRequired != nil {
		client.RequirePKCE = *req.PkceRequired
	}
	client.UpdatedAt = time.Now().UTC()

	if err := h.repos.Clients.Update(ctx, client); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	respondJSON(w, http.StatusOK, toClientResponse(client))
}

func (h *Handler) DeleteClient(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	client, err := h.findClient(ctx, id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "client not found")
		return
	}

	if err := h.repos.Clients.Delete(ctx, client); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) findClient(ctx context.Context, id string) (*domain.Client, error) {
	c, err := h.repos.Clients.Read(ctx, entity.NewIDFromString(id))
	if err == nil && c != nil {
		return c, nil
	}
	return h.repos.Clients.MatchOne(ctx, specification.Attr{
		Name:       "client_id",
		Value:      id,
		Comparison: specification.ComparisonEq,
	})
}

// ============================================================================
// Service Users
// ============================================================================

func (h *Handler) ListServiceUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	services, err := h.repos.ServiceUsers.ReadAll(ctx)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	result := make([]gen.ServiceUserResponse, 0, len(services))
	for _, s := range services {
		result = append(result, toServiceUserResponse(s))
	}
	respondJSON(w, http.StatusOK, result)
}

func (h *Handler) CreateServiceUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req gen.CreateServiceUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	if req.ServiceName == "" || req.ClientId == "" {
		respondError(w, http.StatusBadRequest, "validation_error", "service_name and client_id are required")
		return
	}

	now := time.Now().UTC()
	serviceUser := &domain.ServiceUser{
		ServiceName: req.ServiceName,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if req.Description != nil {
		serviceUser.Description = *req.Description
	}

	created, err := h.repos.ServiceUsers.Create(ctx, serviceUser)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	respondJSON(w, http.StatusCreated, toServiceUserResponse(created))
}

func (h *Handler) GetServiceUser(w http.ResponseWriter, r *http.Request, id string) {
	serviceUser, err := h.findServiceUser(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "service user not found")
		return
	}
	respondJSON(w, http.StatusOK, toServiceUserResponse(serviceUser))
}

func (h *Handler) UpdateServiceUser(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	serviceUser, err := h.findServiceUser(ctx, id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "service user not found")
		return
	}

	var req gen.UpdateServiceUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	if req.ServiceName != nil && *req.ServiceName != "" {
		serviceUser.ServiceName = *req.ServiceName
	}
	if req.Description != nil {
		serviceUser.Description = *req.Description
	}
	serviceUser.UpdatedAt = time.Now().UTC()

	if err := h.repos.ServiceUsers.Update(ctx, serviceUser); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	respondJSON(w, http.StatusOK, toServiceUserResponse(serviceUser))
}

func (h *Handler) DeleteServiceUser(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	serviceUser, err := h.findServiceUser(ctx, id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "service user not found")
		return
	}

	if err := h.repos.ServiceUsers.Delete(ctx, serviceUser); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) findServiceUser(ctx context.Context, id string) (*domain.ServiceUser, error) {
	s, err := h.repos.ServiceUsers.Read(ctx, entity.NewIDFromString(id))
	if err == nil && s != nil {
		return s, nil
	}
	return h.repos.ServiceUsers.MatchOne(ctx, specification.Attr{
		Name:       "service_name",
		Value:      id,
		Comparison: specification.ComparisonEq,
	})
}

// ============================================================================
// Sessions
// ============================================================================

func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sessions, err := h.repos.Sessions.ReadAll(ctx)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	result := make([]gen.SessionResponse, 0, len(sessions))
	for _, s := range sessions {
		result = append(result, toSessionResponse(s))
	}
	respondJSON(w, http.StatusOK, result)
}

func (h *Handler) GetSession(w http.ResponseWriter, r *http.Request, id string) {
	session, err := h.findSession(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	respondJSON(w, http.StatusOK, toSessionResponse(session))
}

func (h *Handler) DeleteSession(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	session, err := h.findSession(ctx, id)
	if err != nil {
		respondError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}

	if err := h.repos.Sessions.Delete(ctx, session); err != nil {
		respondError(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) findSession(ctx context.Context, id string) (*domain.Session, error) {
	s, err := h.repos.Sessions.Read(ctx, entity.NewIDFromString(id))
	if err == nil && s != nil {
		return s, nil
	}
	return h.repos.Sessions.MatchOne(ctx, specification.Attr{
		Name:       "session_id",
		Value:      id,
		Comparison: specification.ComparisonEq,
	})
}

// ============================================================================
// Serialization Helpers
// ============================================================================

func toUserResponse(u *domain.User) gen.UserResponse {
	idStr := string(u.GetID())
	status := gen.UserResponseStatusActive
	return gen.UserResponse{
		Id:        idStr,
		Email:     u.Email,
		Username:  u.Username,
		Name:      &u.Name,
		Status:    status,
		CreatedAt: &u.CreatedAt,
		UpdatedAt: &u.UpdatedAt,
	}
}

func toClientResponse(c *domain.Client) gen.ClientResponse {
	idStr := string(c.GetID())
	redirectURIs := c.RedirectURIs
	grantTypes := c.AllowedGrantTypes
	responseTypes := []string{"code"}
	scopes := c.AllowedScopes
	pkce := c.RequirePKCE

	return gen.ClientResponse{
		Id:            idStr,
		ClientId:      c.ClientID,
		ClientName:    c.ClientName,
		RedirectUris:  redirectURIs,
		GrantTypes:    grantTypes,
		ResponseTypes: responseTypes,
		Scopes:        &scopes,
		PkceRequired:  &pkce,
		CreatedAt:     &c.CreatedAt,
		UpdatedAt:     &c.UpdatedAt,
	}
}

func toServiceUserResponse(s *domain.ServiceUser) gen.ServiceUserResponse {
	idStr := string(s.GetID())
	desc := s.Description
	status := gen.ServiceUserResponseStatusActive
	return gen.ServiceUserResponse{
		Id:          idStr,
		ServiceName: s.ServiceName,
		ClientId:    s.ServiceName,
		Description: &desc,
		Status:      status,
		CreatedAt:   &s.CreatedAt,
		UpdatedAt:   &s.UpdatedAt,
	}
}

func toSessionResponse(s *domain.Session) gen.SessionResponse {
	idStr := string(s.GetID())
	amr := s.AMR
	return gen.SessionResponse{
		Id:           idStr,
		SessionId:    s.SessionID,
		Subject:      s.Subject,
		ClientId:     s.ClientID,
		Acr:          &s.ACR,
		Amr:          &amr,
		CreatedAt:    &s.CreatedAt,
		ExpiresAt:    s.ExpiresAt,
		LastActivity: &s.AuthTime,
	}
}

func respondJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func respondError(w http.ResponseWriter, status int, code, message string) {
	respondJSON(w, status, gen.Error{
		Code:    code,
		Message: message,
	})
}
