package app

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"os/exec"
	"time"
)

const (
	maxMihomoArchiveSize = 128 << 20
	maxMihomoBinarySize  = 256 << 20
)

func downloadVerifiedMihomo(ctx context.Context, client *http.Client, assetURL, digest, destinationDir string) (string, error) {
	algorithm, expectedDigest, ok := strings.Cut(digest, ":")
	if !ok || algorithm != "sha256" {
		return "", fmt.Errorf("unsupported or missing SHA256 digest")
	}
	expected, err := hex.DecodeString(expectedDigest)
	if err != nil || len(expected) != sha256.Size {
		return "", fmt.Errorf("invalid SHA256 digest")
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		return "", fmt.Errorf("create download request: %w", err)
	}
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("download release asset: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("release asset returned HTTP %d", response.StatusCode)
	}

	archive, err := os.CreateTemp(destinationDir, ".mihomo-download-*.gz")
	if err != nil {
		return "", fmt.Errorf("create temporary archive: %w", err)
	}
	archivePath := archive.Name()
	defer os.Remove(archivePath)

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(archive, hasher), io.LimitReader(response.Body, maxMihomoArchiveSize+1))
	if err != nil {
		archive.Close()
		return "", fmt.Errorf("save release archive: %w", err)
	}
	if n == 0 || n > maxMihomoArchiveSize {
		archive.Close()
		return "", fmt.Errorf("release archive size is invalid")
	}
	if !strings.EqualFold(hex.EncodeToString(hasher.Sum(nil)), expectedDigest) {
		archive.Close()
		return "", fmt.Errorf("release archive SHA256 mismatch")
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		archive.Close()
		return "", fmt.Errorf("rewind release archive: %w", err)
	}

	gz, err := gzip.NewReader(archive)
	if err != nil {
		archive.Close()
		return "", fmt.Errorf("open gzip archive: %w", err)
	}
	binary, err := os.CreateTemp(destinationDir, ".mihomo-staged-*")
	if err != nil {
		gz.Close()
		archive.Close()
		return "", fmt.Errorf("create staged binary: %w", err)
	}
	binaryPath := binary.Name()
	cleanupBinary := func() { _ = os.Remove(binaryPath) }
	n, copyErr := io.Copy(binary, io.LimitReader(gz, maxMihomoBinarySize+1))
	gzipErr := gz.Close()
	archiveErr := archive.Close()
	if copyErr != nil || gzipErr != nil || archiveErr != nil {
		binary.Close()
		cleanupBinary()
		return "", fmt.Errorf("extract release binary: %w", errorsJoin(copyErr, gzipErr, archiveErr))
	}
	if n == 0 || n > maxMihomoBinarySize {
		binary.Close()
		cleanupBinary()
		return "", fmt.Errorf("extracted binary size is invalid")
	}
	if err := binary.Chmod(0o755); err != nil {
		binary.Close()
		cleanupBinary()
		return "", fmt.Errorf("set staged binary permissions: %w", err)
	}
	if err := binary.Sync(); err != nil {
		binary.Close()
		cleanupBinary()
		return "", fmt.Errorf("sync staged binary: %w", err)
	}
	if err := binary.Close(); err != nil {
		cleanupBinary()
		return "", fmt.Errorf("close staged binary: %w", err)
	}
	return filepath.Clean(binaryPath), nil
}

func errorsJoin(errs ...error) error {
	var present []error
	for _, err := range errs {
		if err != nil {
			present = append(present, err)
		}
	}
	if len(present) == 0 {
		return nil
	}
	return fmt.Errorf("%v", present)
}

func runMihomoSystemctl(action string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", action, "mihomo").CombinedOutput()
}
