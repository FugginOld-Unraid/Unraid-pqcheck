package scan

import "testing"

func TestIsClosed(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want bool
	}{
		{"refused", "connection refused (nothing listening)", true},
		{"connect timeout", "timed out connecting", true},
		{"no route", "dial tcp 10.0.0.5:22: connect: no route to host", true},
		{"host down", "dial tcp 10.0.0.5:22: connect: host is down", true},
		{"network unreachable", "dial tcp 10.0.0.5:22: connect: network is unreachable", true},

		{"empty", "", false},
		{"name did not resolve", "hostname did not resolve", false},
		{"read timeout", "reading ServerHello: read tcp 10.0.0.5:443: i/o timeout", false},
		{"reset", "reading banner: read tcp 10.0.0.5:22: read: connection reset by peer", false},
		{"closed before banner", "connection closed before SSH banner (not SSH, or blocked by the server)", false},
		{"not ssh", "no SSH banner received (is this an SSH port?)", false},
		{"not tls", "plain HTTP on this port, not TLS", false},
	}
	for _, tc := range cases {
		if got := IsClosed(tc.msg); got != tc.want {
			t.Fatalf("%s: IsClosed(%q) = %v want %v", tc.name, tc.msg, got, tc.want)
		}
	}
}
