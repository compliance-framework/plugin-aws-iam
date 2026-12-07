# AWS IAM: control mapping

> Scope: SOC 2 (CCF control catalog, `local-dev/oscal-content/SOC2-CCF_Controls-catalog.json`), with the CIS AWS Foundations Benchmark v3 section 1 recommendation each check implements. **Status: draft, awaiting sign-off.**

## Checks

One check is one Rego policy. Bundles are split by subject type, because the policy manager records a result for every subject a bundle runs against.

| # | Policy | Bundle | CIS v3 | SOC 2 controls | Fails when |
|---|---|---|---|---|---|
| 1 | `iam_require_root_mfa` | account | 1.5 | ctrl-cc6-1-004, ctrl-cc6-1-005, ctrl-cc6-1-014 | root `mfa_active` is not true |
| 2 | `iam_deny_root_access_keys` | account | 1.4 | ctrl-cc6-1-014, ctrl-cc6-1-015, ctrl-cc6-3-007 | a root access key or signing certificate is active |
| 3 | `iam_deny_recent_root_usage` | account | 1.7 | ctrl-cc6-1-014, ctrl-cc6-3-002, ctrl-cc6-3-007 | root password or key used within `root_usage_lookback_days` |
| 4 | `iam_require_password_policy` | account | 1.8, 1.9 | ctrl-cc6-1-008, ctrl-cc6-1-009, ctrl-cc6-1-010 | no password policy, or length / reuse / character classes below `data.json` |
| 5 | `iam_require_support_role` | account | 1.17 | ctrl-cc6-1-025, ctrl-cc6-3-015 | no role has `AWSSupportAccess` |
| 6 | `iam_require_console_user_mfa` | user | 1.10 | ctrl-cc6-1-004, ctrl-cc6-1-005 | user has a console password and no MFA |
| 7 | `iam_deny_stale_credentials` | user | 1.12 | ctrl-cc6-2-014, ctrl-cc6-2-016, ctrl-cc6-2-019, ctrl-cc6-2-022 | password or active key unused for more than `max_credential_unused_days` |
| 8 | `iam_require_access_key_rotation` | user | 1.14 | ctrl-cc6-1-003, ctrl-cc6-1-004 | active key older than `max_access_key_age_days` |
| 9 | `iam_deny_multiple_active_access_keys` | user | 1.13 | ctrl-cc6-1-003, ctrl-cc6-2-008 | more than `max_active_access_keys` active keys |
| 10 | `iam_deny_direct_user_policies` | user | 1.15 | ctrl-cc6-2-010, ctrl-cc6-3-001, ctrl-cc6-3-002 | managed policy attached to, or inline policy on, the user |
| 11 | `iam_require_user_tags` | user | none | ctrl-cc6-2-006, ctrl-cc6-2-025, ctrl-cc6-3-013 | a `required_user_tags` tag is missing or empty |
| 12 | `iam_deny_untrusted_role_trust` | role | none | ctrl-cc6-1-014, ctrl-cc6-2-011, ctrl-cc6-3-003 | trust allows `*` or a federated principal without conditions, or an account not in `trusted_account_ids` |
| 13 | `iam_deny_unused_roles` | role | none | ctrl-cc6-2-021, ctrl-cc6-2-022, ctrl-cc6-3-012 | role unused (or never used since creation) for more than `max_role_unused_days` |
| 14 | `iam_deny_full_admin_policies` | managed-policy | 1.16 | ctrl-cc6-1-014, ctrl-cc6-3-002, ctrl-cc6-3-006 | attached customer policy allows `*` (or `*:*`) on `*` |

## `data.json` parameters

| Key | Bundle | Type | Default |
|---|---|---|---|
| `root_usage_lookback_days` | account | number | 90 |
| `min_password_length` | account | number | 14 |
| `password_reuse_prevention` | account | number | 24 |
| `required_password_character_classes` | account | string[] of symbols, numbers, uppercase, lowercase | `[]` |
| `max_credential_unused_days` | user | number | 45 |
| `max_access_key_age_days` | user | number | 90 |
| `max_active_access_keys` | user | number | 1 |
| `direct_policy_exempt_users` | user | string[] | `[]` |
| `required_user_tags` | user | string[] | `["Owner"]` |
| `trusted_account_ids` | role | string[] | `[]` |
| `max_role_unused_days` | role | number | 90 |
| `exclude_service_linked_roles` | role | bool | true |
| `flag_unattached_admin_policies` | managed-policy | bool | false |

## AWS API properties

| Input field | Subject | Source |
|---|---|---|
| `root.*` | account | `GenerateCredentialReport` / `GetCredentialReport`, row `<root_account>` |
| `password_policy.*` (null when absent) | account | `GetAccountPasswordPolicy` (`NoSuchEntity` gives null) |
| `support_policy_role_names` | account | `ListEntitiesForPolicy` on `arn:<partition>:iam::aws:policy/AWSSupportAccess`, filter `Role` |
| `password_enabled`, `password_last_used`, `password_last_changed`, `mfa_active`, `access_keys[]` | user | credential report, row for the user |
| `in_credential_report` | user | whether the user has a row in the report |
| `user_name`, `user_arn`, `path`, `create_date` | user | `ListUsers` |
| `tags` | user | `ListUserTags` |
| `attached_policy_arns`, `inline_policy_names`, `group_names` | user | `ListAttachedUserPolicies`, `ListUserPolicies`, `ListGroupsForUser` |
| `last_used_date`, `tags`, `trust_policy` | role | `GetRole` (`ListRoles` omits `RoleLastUsed` and tags) |
| `is_service_linked` | role | path starts with `/aws-service-role/` |
| `attachment_count`, `document` | managed-policy | `ListPolicies` (`Scope=Local`), `GetPolicyVersion` of the default version |

Policy documents are URL-decoded (RFC 3986) and normalised: `Statement`, `Action`, `Resource` and principal values are always lists, principal keys are lower case, and `"Principal": "*"` becomes `{"aws": ["*"]}`.

## Scope decisions

- **AWS-managed policies are out of scope for #14.** CIS 1.16 targets customer-managed policies; whether `AdministratorAccess` is attached is reviewed through #10 (users) and role ownership.
- **Hardware MFA for root (CIS 1.6) is not checked.** The credential report does not say which device type is in use.
- **Access Analyzer, IAM Identity Center and expired server certificates (CIS 1.19–1.21) are not covered**; they need other APIs and belong in a later plugin or bundle.
- **Not-applicable subjects pass, they do not skip.** A user without a console password passes #6, and a service-linked role passes #13. Skipping would leave a fixed subject's last failing Evidence on the dashboard. The one skip is a user not yet in the credential report (#6–#9), which has no prior Evidence.
- **One account per run.** IAM is global, so the plugin evaluates the account of its credentials once; `accounts` is an allowlist that fails the run on a mismatch, not a filter.
- **No access key IDs in Evidence.** The credential report identifies keys only by slot (1 or 2).
