package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func gzipPayload(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDownloadVerifiedMihomo(t *testing.T) {
	want := []byte("test mihomo executable")
	archive := gzipPayload(t, want)
	sum := sha256.Sum256(archive)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		_, _ = w.Write(archive)
	}))
	defer server.Close()

	dir := t.TempDir()
	path, err := downloadVerifiedMihomo(context.Background(), server.Client(), server.URL, digest, dir)
	if err != nil {
		t.Fatalf("downloadVerifiedMihomo: %v", err)
	}
	defer os.Remove(path)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read staged binary: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("staged binary = %q, want %q", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("staged binary mode = %o, want 755", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || filepath.Base(path) != entries[0].Name() {
		t.Fatalf("unexpected temporary files: %#v", entries)
	}
}

func TestDownloadVerifiedMihomoRejectsDigestMismatch(t *testing.T) {
	archive := gzipPayload(t, []byte("untrusted"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archive)
	}))
	defer server.Close()

	dir := t.TempDir()
	if _, err := downloadVerifiedMihomo(context.Background(), server.Client(), server.URL, "sha256:"+string(bytes.Repeat([]byte("0"), 64)), dir); err == nil {
		t.Fatal("expected SHA256 mismatch")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("temporary files were not cleaned up: %#v", entries)
	}
}

func TestDownloadVerifiedMihomoRejectsInvalidDigestAndGzip(t *testing.T) {
	dir := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not gzip"))
	}))
	defer server.Close()

	if _, err := downloadVerifiedMihomo(context.Background(), server.Client(), server.URL, "sha1:abcd", dir); err == nil {
		t.Fatal("expected unsupported digest to fail")
	}
	sum := sha256.Sum256([]byte("not gzip"))
	if _, err := downloadVerifiedMihomo(context.Background(), server.Client(), server.URL, "sha256:"+hex.EncodeToString(sum[:]), dir); err == nil {
		t.Fatal("expected invalid gzip to fail")
	}
}

func TestDownloadVerifiedMihomoRejectsHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer server.Close()
	sum := sha256.Sum256([]byte("unused"))
	if _, err := downloadVerifiedMihomo(context.Background(), server.Client(), server.URL, "sha256:"+hex.EncodeToString(sum[:]), t.TempDir()); err == nil {
		t.Fatal("expected HTTP 404 to fail")
	}
}
