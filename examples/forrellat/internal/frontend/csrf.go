package frontend

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
)

const (
	// CSRFCookieName is the standard cookie name for CSRF tokens.
	CSRFCookieName = "csrf_token"
	// CSRFHeaderName is the HTTP request header expected for CSRF verification.
	CSRFHeaderName = "X-CSRF-Token"
)

// GenerateCSRFToken returns a cryptographically secure random token string.
func GenerateCSRFToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "csrf_" + hex.EncodeToString(b)
}

// GetOrSetCSRFToken retrieves the CSRF token from the request cookie, or generates a new one
// and attaches it as a cookie to the response.
func GetOrSetCSRFToken(w http.ResponseWriter, r *http.Request, secure bool) string {
	if cookie, err := r.Cookie(CSRFCookieName); err == nil && cookie.Value != "" {
		return cookie.Value
	}

	token := GenerateCSRFToken()
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		SameSite: http.SameSiteLaxMode,
		HttpOnly: false, // Meta tag and JS-accessible for SPA client
		Secure:   secure,
	})

	return token
}

// ValidateCSRF validates that the incoming request's CSRF header matches the CSRF cookie.
func ValidateCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(CSRFCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}

	headerToken := r.Header.Get(CSRFHeaderName)
	if headerToken == "" {
		headerToken = r.Header.Get("x-csrf-token")
	}
	if headerToken == "" {
		// Fallback to form parameter
		headerToken = r.FormValue("csrf_token")
	}

	if headerToken == "" {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(headerToken)) == 1
}
