package config

import (
	"strings"
	"testing"
)

const base = `listen: "127.0.0.1:8080"
state_dir: /tmp/certrelay-test
dns_providers:
  gandi:
    type: gandi
    token_file: /dev/null
certificates:
  - name: example.net
    domains: ["*.example.net", "example.net"]
    dns_provider: gandi
    preferred_chain: "ISRG Root X1"
    targets: [mail]
targets:
  - name: mail
    host: mail.example.net
    host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDqlHCdR3iNpn8L6MPitRdck85GOpKAiIgOFUNNFlFLO"
    verify:
      - address: mail.example.net:25
        server_name: mx.example.net
        starttls: STARTTLS
ssh:
  private_key_file: /dev/null
`

func TestVerifyStartTLS(t *testing.T) {
	cfg, err := Parse([]byte(strings.Replace(base, "STARTTLS", "smtp", 1)))
	if err != nil {
		t.Fatal(err)
	}
	ep := cfg.Target("mail").Verify[0]
	if ep.StartTLS != "smtp" || ep.ServerName != "mx.example.net" {
		t.Fatalf("endpoint %+v", ep)
	}
	if got := cfg.Certificates[0].PreferredChain; got != "ISRG Root X1" {
		t.Fatalf("preferred_chain %q", got)
	}

	if _, err := Parse([]byte(strings.Replace(base, "STARTTLS", "imap", 1))); err == nil || !strings.Contains(err.Error(), `starttls must be empty or "smtp"`) {
		t.Fatalf("starttls imap: want a refusal, got %v", err)
	}
}

func TestAuthLocal(t *testing.T) {
	cfg := strings.Replace(base, "STARTTLS", "smtp", 1)
	cfg = strings.Replace(cfg, `listen: "127.0.0.1:8080"`, `listen: ":8443"`, 1)
	if _, err := Parse([]byte(cfg)); err == nil || !strings.Contains(err.Error(), "no sign-in is set") {
		t.Fatalf("a network listener without sign-in: %v", err)
	}
	c, err := Parse([]byte(cfg + "auth:\n  local: {enabled: true}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Auth.LocalEnabled() || c.Auth.Local.MFA != MFARequired || c.Auth.Open() {
		t.Fatalf("auth.local defaults: %+v", c.Auth.Local)
	}
	if _, err := Parse([]byte(cfg + "auth:\n  local: {enabled: true, mfa: sometimes}\n")); err == nil {
		t.Fatal("mfa: sometimes accepted")
	}
}
