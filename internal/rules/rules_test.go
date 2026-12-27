package rules

import (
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