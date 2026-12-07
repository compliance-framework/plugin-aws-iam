# plugin-aws-iam

A Continuous Compliance Framework plugin that collects AWS IAM state (the credential report, password policy, users, roles and customer-managed policies) and evaluates it against OPA policy bundles, submitting one Evidence record per subject and policy.

IAM is global, so one run covers the whole account the plugin's credentials belong to.

## What it checks

The checks live in four policy bundles, one per subject type:

| Bundle | Subject (`type` label) | Policies |
|---|---|---|
| [plugin-aws-iam-account-policies](https://github.com/compliance-framework/plugin-aws-iam-account-policies) | `iam-account` | root MFA, root access keys, recent root use, password policy, support role |
| [plugin-aws-iam-user-policies](https://github.com/compliance-framework/plugin-aws-iam-user-policies) | `iam-user` | console MFA, stale credentials, key rotation, multiple active keys, direct policies, required tags |
| [plugin-aws-iam-role-policies](https://github.com/compliance-framework/plugin-aws-iam-role-policies) | `iam-role` | untrusted trust policies, unused roles |
| [plugin-aws-iam-managed-policy-policies](https://github.com/compliance-framework/plugin-aws-iam-managed-policy-policies) | `iam-managed-policy` | full `*:*` administrative policies |

The SOC 2 and CIS AWS Foundations v3 mapping for every check is in [docs/control-mapping.md](docs/control-mapping.md).

### SOC 2 coverage

| Control | Checks |
|---|---|
| CC6.1 (logical access, authentication, passwords) | root MFA, root keys, recent root use, password policy, support role, console MFA, key rotation, multiple keys, untrusted trust, full admin |
| CC6.2 (registration and removal of access) | stale credentials, multiple keys, direct policies, required tags, untrusted trust, unused roles |
| CC6.3 (authorisation based on roles) | root keys, recent root use, support role, direct policies, required tags, untrusted trust, unused roles, full admin |

## How bundles map to subjects

A bundle runs only against the subject type its path names: `*iam-account-policies*`, `*iam-user-policies*`, `*iam-role-policies*` or `*iam-managed-policy-policies*`. A path that matches none of them is skipped with a warning. To run a custom bundle, either name it to match or map it in the agent's `policy_behavior` with one of the behaviours `account`, `user`, `role` or `managed-policy`.

Only the data a configured bundle needs is fetched: with no user or account bundle, the credential report is not requested.

## Evidence labels

Labels are identity: the same labels on consecutive runs continue one Evidence stream.

| Subject | Labels |
|---|---|
| account | `provider=aws`, `type=iam-account`, `account_id`, `resource_arn=arn:<partition>:iam::<account>:root` |
| user | `provider=aws`, `type=iam-user`, `account_id`, `user_name`, `user_arn`, `resource_arn` |
| role | `provider=aws`, `type=iam-role`, `account_id`, `role_name`, `role_arn`, `resource_arn` |
| managed policy | `provider=aws`, `type=iam-managed-policy`, `account_id`, `policy_name`, `policy_arn`, `resource_arn` |

Plus anything in `policy_labels`. Evidence never contains access key IDs: the credential report identifies keys only by slot.

## Configuration

| Key | Type | Default | Description |
|---|---|---|---|
| `region` | string | `us-east-1` | Region whose partition hosts IAM. Use `us-gov-west-1` or `cn-north-1` for GovCloud or China. |
| `regions` | comma-separated string | | Accepted for consistency with the other AWS plugins; the first entry is used when `region` is unset. |
| `accounts` | comma-separated string | | Allowlist of account IDs. The run fails if the credentials belong to another account. |
| `policy_labels` | JSON object | | Extra labels on every Evidence record. |
| `credential_report_timeout_seconds` | integer | `120` | How long to wait for AWS to build the credential report. |

Policy thresholds are set in `policy_data`; see [examples/agent-config.yaml](examples/agent-config.yaml) for every key with its default.

Credentials come from the standard AWS chain (environment, shared profile, SSO, instance or task role). The client uses adaptive retry, because IAM's API rate limits are low; per-user and per-role calls run four at a time.

## Required IAM permissions

The `SecurityAudit` AWS-managed policy covers everything. The minimum is:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "sts:GetCallerIdentity",
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "iam:GetAccountPasswordPolicy",
      "iam:ListEntitiesForPolicy",
      "iam:ListUsers",
      "iam:ListUserTags",
      "iam:ListAttachedUserPolicies",
      "iam:ListUserPolicies",
      "iam:ListGroupsForUser",
      "iam:ListRoles",
      "iam:GetRole",
      "iam:ListPolicies",
      "iam:GetPolicyVersion"
    ],
    "Resource": "*"
  }]
}
```

## Behaviour worth knowing

- **Credential report freshness.** AWS rebuilds the credential report at most every four hours. Users created since the last report get `in_credential_report: false`, and the report-based user checks skip them until the next report.
- **Missing password policy** is a finding (`password_policy: null`), not an error.
- **Errors fail the run.** A user, role or policy that fails to load is left out and the run ends `FAILURE`, so a partial fetch is never reported as fully compliant. If the account-level fetch fails, the account checks are not evaluated at all.

## Development

```sh
make test    # go test ./...
make build   # dist/plugin
```

Unit tests use mock IAM and STS clients and need no AWS access. The end-to-end suite is in `local-dev/e2e/iam`.
