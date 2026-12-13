package driver

import (
	"strings"
	"testing"
)

// flags can only be defined once, however many times the tests run
var (
	testSecret = NewSecret("test-secret-value", "CERTGRAPH_TEST_SECRET_VALUE", "test secret")
	_          = NewSecret("test-redact-key", "CERTGRAPH_TEST_REDACT_KEY", "test secret")
)

func TestSecretValue(t *testing.T) {
	s := testSecret
	s.value = ""
	defer func() { s.value = "" }()

	t.Setenv("CERTGRAPH_TEST_SECRET_VALUE", "")
	if got := s.Value(); got != "" {
		t.Errorf("unset secret = %q, want empty", got)
	}

	t.Setenv("CERTGRAPH_TEST_SECRET_VALUE", "from-env")
	if got := s.Value(); got != "from-env" {
		t.Errorf("secret from env = %q", got)
	}

	s.value = "from-flag"
	if got := s.Value(); got != "from-flag" {
		t.Errorf("flag should win over env, got %q", got)
	}
}

func TestRedactArgs(t *testing.T) {
	for _, tc := range []struct {
		args string
		want string
	}{
		{"certgraph -test-redact-key abc example.com", "certgraph -test-redact-key REDACTED example.com"},
		{"certgraph --test-redact-key abc example.com", "certgraph --test-redact-key REDACTED example.com"},
		{"certgraph -test-redact-key=abc example.com", "certgraph -test-redact-key=REDACTED example.com"},
		{"certgraph --test-redact-key=a=b example.com", "certgraph --test-redact-key=REDACTED example.com"},
		{"certgraph -driver ctlogs -json example.com", "certgraph -driver ctlogs -json example.com"},
		{"certgraph -test-redact-key", "certgraph -test-redact-key"},
		{"certgraph -- -test-redact-key abc", "certgraph -- -test-redact-key abc"},
	} {
		args := strings.Fields(tc.args)
		got := strings.Join(RedactArgs(args), " ")
		if got != tc.want {
			t.Errorf("RedactArgs(%q) = %q, want %q", tc.args, got, tc.want)
		}
		if strings.Join(args, " ") != tc.args {
			t.Errorf("RedactArgs changed its input")
		}
	}
}
