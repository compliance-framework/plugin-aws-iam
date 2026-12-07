package internal

import (
	"testing"
	"time"
)

func TestParseConfig_Defaults(t *testing.T) {
	c, err := ParseConfig(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Region != "us-east-1" {
		t.Errorf("Region = %q, want us-east-1", c.Region)
	}
	if c.CredentialReportTimeout != 2*time.Minute {
		t.Errorf("CredentialReportTimeout = %s, want 2m", c.CredentialReportTimeout)
	}
	if len(c.Accounts) != 0 || c.PolicyLabels != nil {
		t.Errorf("unexpected accounts/labels: %v %v", c.Accounts, c.PolicyLabels)
	}
}

func TestParseConfig_RegionPrecedence(t *testing.T) {
	c, err := ParseConfig(map[string]string{"regions": " us-gov-west-1 , us-gov-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Region != "us-gov-west-1" {
		t.Errorf("Region from regions = %q, want us-gov-west-1", c.Region)
	}
	c, err = ParseConfig(map[string]string{"region": "cn-north-1", "regions": "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Region != "cn-north-1" {
		t.Errorf("region should win over regions, got %q", c.Region)
	}
}

func TestParseConfig_Accounts(t *testing.T) {
	c, err := ParseConfig(map[string]string{"accounts": "111111111111, 222222222222"})
	if err != nil {
		t.Fatal(err)
	}
	if !c.AccountAllowed("222222222222") || c.AccountAllowed("333333333333") {
		t.Errorf("allowlist not applied: %v", c.Accounts)
	}
	if _, err := ParseConfig(map[string]string{"accounts": "12345"}); err == nil {
		t.Error("expected error for malformed account ID")
	}
	open, _ := ParseConfig(map[string]string{})
	if !open.AccountAllowed("333333333333") {
		t.Error("empty allowlist should allow any account")
	}
}

func TestParseConfig_PolicyLabelsAndTimeout(t *testing.T) {
	c, err := ParseConfig(map[string]string{
		"policy_labels":                     `{"env":"prod"}`,
		"credential_report_timeout_seconds": "30",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.PolicyLabels["env"] != "prod" {
		t.Errorf("policy_labels = %v", c.PolicyLabels)
	}
	if c.CredentialReportTimeout != 30*time.Second {
		t.Errorf("timeout = %s", c.CredentialReportTimeout)
	}
	for _, bad := range []map[string]string{
		{"policy_labels": "not json"},
		{"credential_report_timeout_seconds": "0"},
		{"credential_report_timeout_seconds": "abc"},
		{"region": "us east 1"},
	} {
		if _, err := ParseConfig(bad); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}
}
