package internal

import "encoding/json"

// Resource types, used both as the OPA input's resource_type and as the
// Evidence "type" label.
const (
	ResourceTypeAccount       = "iam-account"
	ResourceTypeUser          = "iam-user"
	ResourceTypeRole          = "iam-role"
	ResourceTypeManagedPolicy = "iam-managed-policy"
)

// Timestamps in every context are RFC3339 strings in UTC, or null when AWS
// reports no value ("N/A", "no_information", never used). Policies compute ages
// with time.parse_rfc3339_ns against time.now_ns().

// RootAccountContext is the root user's row of the credential report.
type RootAccountContext struct {
	MFAActive              bool    `json:"mfa_active"`
	PasswordLastUsed       *string `json:"password_last_used"`
	AccessKey1Active       bool    `json:"access_key_1_active"`
	AccessKey1LastUsedDate *string `json:"access_key_1_last_used_date"`
	AccessKey2Active       bool    `json:"access_key_2_active"`
	AccessKey2LastUsedDate *string `json:"access_key_2_last_used_date"`
	Cert1Active            bool    `json:"cert_1_active"`
	Cert2Active            bool    `json:"cert_2_active"`
}

// PasswordPolicyContext mirrors the account password policy. The pointer on
// AccountContext is nil when the account has no password policy at all.
type PasswordPolicyContext struct {
	MinimumPasswordLength      int  `json:"minimum_password_length"`
	PasswordReusePrevention    int  `json:"password_reuse_prevention"`
	MaxPasswordAge             int  `json:"max_password_age"`
	ExpirePasswords            bool `json:"expire_passwords"`
	HardExpiry                 bool `json:"hard_expiry"`
	AllowUsersToChangePassword bool `json:"allow_users_to_change_password"`
	RequireSymbols             bool `json:"require_symbols"`
	RequireNumbers             bool `json:"require_numbers"`
	RequireUppercaseCharacters bool `json:"require_uppercase_characters"`
	RequireLowercaseCharacters bool `json:"require_lowercase_characters"`
}

// AccountContext is the OPA input for account-level checks.
type AccountContext struct {
	ResourceType                string                 `json:"resource_type"`
	AccountID                   string                 `json:"account_id"`
	Partition                   string                 `json:"partition"`
	CredentialReportGeneratedAt *string                `json:"credential_report_generated_at"`
	Root                        RootAccountContext     `json:"root"`
	PasswordPolicy              *PasswordPolicyContext `json:"password_policy"`
	SupportPolicyArn            string                 `json:"support_policy_arn"`
	SupportPolicyRoleNames      []string               `json:"support_policy_role_names"`
}

// AccessKeyContext is one of a user's two access key slots in the credential
// report. AWS does not put key IDs in the report, so evidence never holds one.
type AccessKeyContext struct {
	Slot         int     `json:"slot"`
	Active       bool    `json:"active"`
	LastRotated  *string `json:"last_rotated"`
	LastUsedDate *string `json:"last_used_date"`
}

// UserContext is the OPA input for per-user checks.
type UserContext struct {
	ResourceType                string             `json:"resource_type"`
	AccountID                   string             `json:"account_id"`
	UserName                    string             `json:"user_name"`
	UserArn                     string             `json:"user_arn"`
	UserID                      string             `json:"user_id"`
	Path                        string             `json:"path"`
	CreateDate                  *string            `json:"create_date"`
	InCredentialReport          bool               `json:"in_credential_report"`
	PasswordEnabled             bool               `json:"password_enabled"`
	PasswordLastUsed            *string            `json:"password_last_used"`
	PasswordLastChanged         *string            `json:"password_last_changed"`
	MFAActive                   bool               `json:"mfa_active"`
	AccessKeys                  []AccessKeyContext `json:"access_keys"`
	ActiveAccessKeyCount        int                `json:"active_access_key_count"`
	AttachedPolicyArns          []string           `json:"attached_policy_arns"`
	InlinePolicyNames           []string           `json:"inline_policy_names"`
	GroupNames                  []string           `json:"group_names"`
	Tags                        map[string]string  `json:"tags"`
	CredentialReportGeneratedAt *string            `json:"credential_report_generated_at"`
}

// RoleContext is the OPA input for per-role checks.
type RoleContext struct {
	ResourceType    string            `json:"resource_type"`
	AccountID       string            `json:"account_id"`
	RoleName        string            `json:"role_name"`
	RoleArn         string            `json:"role_arn"`
	RoleID          string            `json:"role_id"`
	Path            string            `json:"path"`
	CreateDate      *string           `json:"create_date"`
	IsServiceLinked bool              `json:"is_service_linked"`
	LastUsedDate    *string           `json:"last_used_date"`
	LastUsedRegion  *string           `json:"last_used_region"`
	TrustPolicy     PolicyDocument    `json:"trust_policy"`
	Tags            map[string]string `json:"tags"`
}

// ManagedPolicyContext is the OPA input for customer-managed policy checks.
type ManagedPolicyContext struct {
	ResourceType     string         `json:"resource_type"`
	AccountID        string         `json:"account_id"`
	PolicyName       string         `json:"policy_name"`
	PolicyArn        string         `json:"policy_arn"`
	PolicyID         string         `json:"policy_id"`
	Path             string         `json:"path"`
	DefaultVersionID string         `json:"default_version_id"`
	AttachmentCount  int            `json:"attachment_count"`
	CreateDate       *string        `json:"create_date"`
	UpdateDate       *string        `json:"update_date"`
	Document         PolicyDocument `json:"document"`
}

// ToOPAInput serialises c for OPA.
func (c AccountContext) ToOPAInput() (map[string]interface{}, error) { return toMap(c) }

// ToOPAInput serialises c for OPA.
func (c UserContext) ToOPAInput() (map[string]interface{}, error) { return toMap(c) }

// ToOPAInput serialises c for OPA.
func (c RoleContext) ToOPAInput() (map[string]interface{}, error) { return toMap(c) }

// ToOPAInput serialises c for OPA.
func (c ManagedPolicyContext) ToOPAInput() (map[string]interface{}, error) { return toMap(c) }

func toMap(v interface{}) (map[string]interface{}, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}
