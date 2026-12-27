package rules

import (
	"testing"
)

func TestLoadMissingRequiredLists(t *testing.T) {
	cases := []struct{ name, body string }{
		{"empty object", `{}`},
		{"null", `null`},
		{"only ssh_client_order", `{"ssh_client_order": ["a"]}`},
		{"only tls_client_groups", `{"tls_client_groups": ["b"]}`},
		{"empty ssh_client_order", `{"ssh_client_order": [], "tls_client_groups": ["b"]}`},
		{"empty tls_client_groups", `{"ssh_client_order": ["a"], "tls_client_groups": []}`},
	}
	want := "rules file is missing tls_client_groups or ssh_client_order"
	for _, tc := range cases {
		r, err := Load(writeRules(t, tc.body))
		if r != nil || err == nil || err.Error() != want {
			t.Fatalf("%s: got %v %v", tc.name, r, err)
		}
	}
}
