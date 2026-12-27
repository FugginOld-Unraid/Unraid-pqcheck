package rules

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEmbedded(t *testing.T) {
	r, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if r.Version == "" {
		t.Fatal("version is empty")
	}
	sizes := map[string]int{
		"ssh_kex":           len(r.SSHKex),
		"ssh_client_order":  len(r.SSHClientOrder),
		"ssh_hostkey":       len(r.SSHHostKey),
		"tls_groups":        len(r.TLSGroups),
		"tls_client_groups": len(r.TLSClientGroups),
		"cert_signatures":   len(r.CertSignatures),
	}
	for key, n := range sizes {
		if n == 0 {
			t.Fatalf("%s is empty", key)
		}
	}
}

// writeRules puts body in a temporary rules file and returns its path.
func writeRules(t *testing.T, body string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestLoadCustomFile(t *testing.T) {
	r, err := Load(writeRules(t, `{
		"version": "test-1",
		"comment": "unknown keys are ignored",
		"ssh_kex": [{"name": "my-kex", "class": "pq"}],
		"ssh_client_order": ["my-kex"],
		"tls_client_groups": ["my-group"]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != "test-1" {
		t.Fatalf("version %q want %q", r.Version, "test-1")
	}
	if got := r.ClassifySSHKex("my-kex").Class; got != PQ {
		t.Fatalf("my-kex: got %q want %q", got, PQ)
	}
	// The file replaces the built-in rules. It is not merged with them.
	if got := r.ClassifySSHKex("curve25519-sha256").Class; got != Unknown {
		t.Fatalf("curve25519-sha256: got %q want %q", got, Unknown)
	}
	if len(r.TLSGroups) != 0 {
		t.Fatalf("tls_groups: got %d entries want 0", len(r.TLSGroups))
	}
}

func TestLoadUnreadableFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.json")
	r, err := Load(missing)
	if r != nil {
		t.Fatal("want nil rules")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got %v want fs.ErrNotExist", err)
	}
	if !strings.HasPrefix(err.Error(), "reading rules: ") {
		t.Fatalf("got %q", err)
	}

	// A directory exists but cannot be read as a file.
	r, err = Load(t.TempDir())
	if r != nil || err == nil || !strings.HasPrefix(err.Error(), "reading rules: ") {
		t.Fatalf("directory: got %v %v", r, err)
	}
}
