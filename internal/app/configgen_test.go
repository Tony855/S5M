package app

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWriteConfigAtomicallyReplacesFileWithPrivatePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("old: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: Config{ConfigPath: path}}
	const want = "new: true\n"
	if err := a.writeConfigAtomically(want); err != nil {
		t.Fatalf("writeConfigAtomically: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read active config: %v", err)
	}
	if string(got) != want {
		t.Fatalf("active config = %q, want %q", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat active config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("active config permissions = %o, want 600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.yaml" {
		t.Fatalf("temporary config files were not cleaned up: %#v", entries)
	}
}

func TestWriteConfigAtomicallyDoesNotReplaceDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: Config{ConfigPath: path}}
	if err := a.writeConfigAtomically("mode: rule\n"); err == nil {
		t.Fatal("expected replacing a directory to fail")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat original path: %v", err)
	}
	if !info.IsDir() {
		t.Fatal("failed write replaced the original directory")
	}
}

func TestMihomoSecretYAML(t *testing.T) {
	for _, secret := range []string{"", "a-secret-with:yaml # characters", "quoted\\\"secret", "line1\\nline2"} {
		encoded, err := mihomoSecretYAML(secret)
		if err != nil {
			t.Fatalf("mihomoSecretYAML(%q): %v", secret, err)
		}
		var decoded string
		if err := yaml.Unmarshal([]byte(encoded), &decoded); err != nil {
			t.Fatalf("decode encoded secret %q: %v", encoded, err)
		}
		if decoded != secret {
			t.Fatalf("decoded secret = %q, want %q", decoded, secret)
		}
	}
}
