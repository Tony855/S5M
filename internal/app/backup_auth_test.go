package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"testing/fstest"

	"github.com/golang-jwt/jwt/v5"
)

func TestBackupDownloadDoesNotAcceptQueryToken(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	a := &App{jwtKey: key}
	static := fstest.MapFS{}
	handler := a.Router(static)

	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": int64(1),
		"usr": "admin",
		"role": "admin",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(key)
	if err != nil {
		t.Fatalf("sign test token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/backup?token="+token, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}
