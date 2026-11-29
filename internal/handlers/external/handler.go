package external

import (
	"context"
	"encoding/json"
	"net/http"

	proto "github.com/davfer/gauss/api/proto"
	"github.com/davfer/gauss/internal/engine"
	"github.com/davfer/gorfc/rfc8259"
	"github.com/davfer/gorfc/rfc9110"
)

// Ensure Handler satisfies proto.ExternalProviderServer at compile-time.
var _ proto.ExternalProviderServer = (*Handler)(nil)

// Handler implements the protoc-generated proto.ExternalProviderServer interface.
type Handler struct {
	proto.UnimplementedExternalProviderServer
	engine *engine.AuthEngine
}

// NewHandler creates a new ExternalProviderServer implementation backed by the core AuthEngine.
func NewHandler(engine *engine.AuthEngine) *Handler {
	return &Handler{
		engine: engine,
	}
}

// Init handles initial challenge discovery for new authentication sessions.
func (h *Handler) Init(ctx context.Context, req *proto.InitRequest) (*proto.AuthResult, error) {
	return h.engine.Init(ctx, req)
}

// Authenticate evaluates presented proofs and advances authentication state.
func (h *Handler) Authenticate(ctx context.Context, req *proto.ProofPayload) (*proto.AuthResult, error) {
	return h.engine.Authenticate(ctx, req)
}

// Resume retrieves in-flight session challenges using an existing session identifier.
func (h *Handler) Resume(ctx context.Context, req *proto.ResumeRequest) (*proto.AuthResult, error) {
	return h.engine.Resume(ctx, req)
}

// Cancel terminates an active authentication session.
func (h *Handler) Cancel(ctx context.Context, req *proto.CancelRequest) (*proto.CancelResult, error) {
	return h.engine.Cancel(ctx, req)
}

// HTTPHandler returns an http.Handler that translates HTTP REST/JSON calls
// into proto.ExternalProviderServer method invocations.
func HTTPHandler(srv proto.ExternalProviderServer) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/init", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method must be POST")
			return
		}
		var req proto.InitRequest
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		res, err := srv.Init(r.Context(), &req)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INIT_ERROR", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/v1/authenticate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method must be POST")
			return
		}
		var payload proto.ProofPayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "Failed to parse JSON")
			return
		}
		res, err := srv.Authenticate(r.Context(), &payload)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "AUTH_ERROR", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/v1/resume", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method must be POST")
			return
		}
		var req proto.ResumeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "Failed to parse JSON")
			return
		}
		res, err := srv.Resume(r.Context(), &req)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "RESUME_ERROR", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/v1/cancel", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method must be POST")
			return
		}
		var req proto.CancelRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "Failed to parse JSON")
			return
		}
		res, err := srv.Cancel(r.Context(), &req)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "CANCEL_ERROR", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"service": "gauss-external",
		})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set(rfc9110.HeaderContentType, rfc8259.MediaTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": message,
		},
	})
}
