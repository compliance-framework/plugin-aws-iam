package internal

import (
	"strings"
	"testing"
	"time"
)

const reportHeader = "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated"

func sampleReport() string {
	return strings.Join([]string{
		reportHeader,
		"<root_account>,arn:aws:iam::111111111111:root,2020-01-01T00:00:00+00:00,not_supported,2026-11-30T10:00:00+00:00,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
		"alice,arn:aws:iam::111111111111:user/alice,2024-03-01T09:00:00+00:00,true,no_information,2024-03-01T09:05:00+00:00,N/A,false,true,2024-03-01T09:10:00+00:00,2026-12-01T08:00:00+00:00,eu-west-1,s3,true,2025-06-01T00:00:00Z,N/A,N/A,N/A,false,N/A,false,N/A",
		"bot,arn:aws:iam::111111111111:user/ci/bot,2025-01-01T00:00:00+00:00,false,N/A,N/A,N/A,false,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
	}, "\n") + "\n"
}

func TestParseCredentialReport(t *testing.T) {
	gen := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	r, err := ParseCredentialReport([]byte(sampleReport()), &gen)
	if err != nil {
		t.Fatal(err)
	}
	if r.GeneratedAt == nil || *r.GeneratedAt != "2026-12-07T12:00:00Z" {
		t.Errorf("GeneratedAt = %v", r.GeneratedAt)
	}
	if r.Root == nil || !r.Root.MFAActive || r.Root.PasswordEnabled {
		t.Fatalf("root row wrong: %+v", r.Root)
	}
	if r.Root.PasswordLastUsed == nil || *r.Root.PasswordLastUsed != "2026-11-30T10:00:00Z" {
		t.Errorf("root password_last_used = %v", r.Root.PasswordLastUsed)
	}
	if len(r.Users) != 2 {
		t.Fatalf("got %d users, want 2", len(r.Users))
	}

	alice := r.Users["alice"]
	if !alice.PasswordEnabled || alice.MFAActive {
		t.Errorf("alice flags wrong: %+v", alice)
	}
	if alice.PasswordLastUsed != nil {
		t.Errorf("no_information should be nil, got %v", *alice.PasswordLastUsed)
	}
	if !alice.AccessKey1Active || !alice.AccessKey2Active {
		t.Errorf("alice keys should both be active")
	}
	if alice.AccessKey2Rotated == nil || *alice.AccessKey2Rotated != "2025-06-01T00:00:00Z" {
		t.Errorf("Z-suffixed timestamp not parsed: %v", alice.AccessKey2Rotated)
	}
	if alice.AccessKey2LastUsed != nil {
		t.Errorf("N/A should be nil")
	}

	if _, ok := r.Users["bot"]; !ok {
		t.Error("bot missing")
	}
}

func TestParseCredentialReport_ColumnsByName(t *testing.T) {
	// AWS may reorder or add columns; parsing must use header names.
	csv := "arn,user,extra,password_enabled,mfa_active,user_creation_time,password_last_used,password_last_changed,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,cert_1_active,cert_2_active\n" +
		"arn:aws:iam::111111111111:root,<root_account>,x,not_supported,false,N/A,N/A,N/A,true,N/A,N/A,false,N/A,N/A,false,false\n"
	r, err := ParseCredentialReport([]byte(csv), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Root.AccessKey1Active || r.Root.MFAActive {
		t.Errorf("root parsed wrongly: %+v", r.Root)
	}
	if r.GeneratedAt != nil {
		t.Error("nil generated time should stay nil")
	}
}

func TestParseCredentialReport_Errors(t *testing.T) {
	cases := map[string]string{
		"empty":          "",
		"missing column": "user,arn\n<root_account>,arn:aws:iam::1:root\n",
		"no root":        reportHeader + "\n" + "bob,arn:aws:iam::111111111111:user/bob,N/A,false,N/A,N/A,N/A,false,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n",
		"short row":      reportHeader + "\n<root_account>,arn\n",
	}
	for name, content := range cases {
		if _, err := ParseCredentialReport([]byte(content), nil); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
