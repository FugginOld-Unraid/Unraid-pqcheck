package rules

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestLoadMalformedJSON(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		syntax bool // true: *json.SyntaxError, false: *json.UnmarshalTypeError
	}{
		{"empty file", "", true},
		{"not json", "not json", true},
		{"truncated", `{"version": "x"`, true},
		{"top level array", `[]`, false},
		{"list is a string", `{"ssh_client_order": "my-kex"}`, false},
		{"id too large", `{"tls_groups": [{"name": "g", "id": 65536}]}`, false},
	}
	for _, tc := range cases {
		r, err := Load(writeRules(t, tc.body))
		if r != nil || err == nil {
			t.Fatalf("%s: got %v %v", tc.name, r, err)
		}
		if !strings.HasPrefix(err.Error(), "parsing rules: ") {
			t.Fatalf("%s: got %q", tc.name, err)
		}
		var se *json.SyntaxError
		var te *json.UnmarshalTypeError
		if tc.syntax && !errors.As(err, &se) {
			t.Fatalf("%s: got %v want *json.SyntaxError", tc.name, err)
		}
		if !tc.syntax && !errors.As(err, &te) {
			t.Fatalf("%s: got %v want *json.UnmarshalTypeError", tc.name, err)
		}
	}
}
