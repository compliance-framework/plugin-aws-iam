package internal

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"time"
)

// RootUserName is the credential report's name for the account root user.
const RootUserName = "<root_account>"

// CredentialReportRow is one parsed row of the IAM credential report.
type CredentialReportRow struct {
	User                string
	Arn                 string
	UserCreationTime    *string
	PasswordEnabled     bool
	PasswordLastUsed    *string
	PasswordLastChanged *string
	MFAActive           bool
	AccessKey1Active    bool
	AccessKey1Rotated   *string
	AccessKey1LastUsed  *string
	AccessKey2Active    bool
	AccessKey2Rotated   *string
	AccessKey2LastUsed  *string
	Cert1Active         bool
	Cert2Active         bool
}

// CredentialReport is the parsed report, keyed by user name.
type CredentialReport struct {
	GeneratedAt *string
	Root        *CredentialReportRow
	Users       map[string]CredentialReportRow
}

// requiredColumns are the report columns this plugin reads. AWS has added
// columns over time, so columns are looked up by header name, never position.
var requiredColumns = []string{
	"user", "arn", "user_creation_time", "password_enabled", "password_last_used",
	"password_last_changed", "mfa_active",
	"access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date",
	"access_key_2_active", "access_key_2_last_rotated", "access_key_2_last_used_date",
	"cert_1_active", "cert_2_active",
}

// ParseCredentialReport parses the CSV content returned by GetCredentialReport.
func ParseCredentialReport(content []byte, generatedAt *time.Time) (*CredentialReport, error) {
	r := csv.NewReader(bytes.NewReader(content))
	r.FieldsPerRecord = -1

	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("reading credential report header: %w", err)
	}
	col := make(map[string]int, len(header))
	for i, name := range header {
		col[strings.TrimSpace(name)] = i
	}
	for _, name := range requiredColumns {
		if _, ok := col[name]; !ok {
			return nil, fmt.Errorf("credential report is missing column %q", name)
		}
	}

	report := &CredentialReport{
		GeneratedAt: formatTime(generatedAt),
		Users:       map[string]CredentialReportRow{},
	}
	line := 1
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		line++
		if err != nil {
			return nil, fmt.Errorf("reading credential report line %d: %w", line, err)
		}
		if len(rec) < len(header) {
			return nil, fmt.Errorf("credential report line %d has %d fields, want %d", line, len(rec), len(header))
		}
		get := func(name string) string { return strings.TrimSpace(rec[col[name]]) }

		row := CredentialReportRow{
			User:                get("user"),
			Arn:                 get("arn"),
			UserCreationTime:    reportTime(get("user_creation_time")),
			PasswordEnabled:     reportBool(get("password_enabled")),
			PasswordLastUsed:    reportTime(get("password_last_used")),
			PasswordLastChanged: reportTime(get("password_last_changed")),
			MFAActive:           reportBool(get("mfa_active")),
			AccessKey1Active:    reportBool(get("access_key_1_active")),
			AccessKey1Rotated:   reportTime(get("access_key_1_last_rotated")),
			AccessKey1LastUsed:  reportTime(get("access_key_1_last_used_date")),
			AccessKey2Active:    reportBool(get("access_key_2_active")),
			AccessKey2Rotated:   reportTime(get("access_key_2_last_rotated")),
			AccessKey2LastUsed:  reportTime(get("access_key_2_last_used_date")),
			Cert1Active:         reportBool(get("cert_1_active")),
			Cert2Active:         reportBool(get("cert_2_active")),
		}
		if row.User == RootUserName {
			root := row
			report.Root = &root
			continue
		}
		report.Users[row.User] = row
	}

	if report.Root == nil {
		return nil, fmt.Errorf("credential report has no %s row", RootUserName)
	}
	return report, nil
}

// reportBool reads the report's "true"/"false" columns. "not_supported" (the
// root user's password_enabled) and anything else read as false.
func reportBool(v string) bool {
	return strings.EqualFold(v, "true")
}

// reportTime normalises a report timestamp to RFC3339 UTC, or nil for the
// report's placeholders ("N/A", "no_information", "not_supported") and for
// anything that does not parse.
func reportTime(v string) *string {
	switch strings.ToLower(v) {
	case "", "n/a", "no_information", "not_supported":
		return nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil
	}
	return formatTime(&t)
}

func formatTime(t *time.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}
