package internal

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/hashicorp/go-hclog"
)

// These tests run the real policy bundles against contexts built by the real
// fetcher, so a field-name mismatch between the Go contexts and the Rego shows
// up as a wrong result. They need the bundle repositories checked out next to
// this one (or IAM_POLICY_BUNDLES_DIR pointing at their parent) and skip
// otherwise.

func bundleDir(t *testing.T, bundle string) string {
	t.Helper()
	parent := os.Getenv("IAM_POLICY_BUNDLES_DIR")
	if parent == "" {
		parent = filepath.Join("..", "..")
	}
	dir := filepath.Join(parent, "plugin-aws-iam-"+bundle+"-policies", "policies")
	if _, err := os.Stat(filepath.Join(dir, "data.json")); err != nil {
		t.Skipf("bundle %s not checked out at %s", bundle, dir)
	}
	return dir
}

func bundleData(t *testing.T, dir string) map[string]interface{} {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "data.json"))
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]interface{}
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	return data
}

type evalSummary struct {
	satisfied    int
	notSatisfied int
	violations   []string
}

func summarise(t *testing.T, evs []*proto.Evidence, wantLabels map[string]string) evalSummary {
	t.Helper()
	var s evalSummary
	for _, ev := range evs {
		switch ev.GetStatus().GetState() {
		case proto.EvidenceStatusState_EVIDENCE_STATUS_STATE_SATISFIED:
			s.satisfied++
		case proto.EvidenceStatusState_EVIDENCE_STATUS_STATE_NOT_SATISFIED:
			s.notSatisfied++
		}
		for _, p := range ev.GetProps() {
			if p.GetName() == "_violation_id" {
				s.violations = append(s.violations, p.GetValue())
			}
		}
		for k, v := range wantLabels {
			if got := ev.GetLabels()[k]; got != v {
				t.Errorf("evidence %q label %s = %q, want %q", ev.GetTitle(), k, got, v)
			}
		}
	}
	sort.Strings(s.violations)
	return s
}

func daysAgo(d int) time.Time { return time.Now().UTC().AddDate(0, 0, -d) }

func rfc(d int) string { return daysAgo(d).Format(time.RFC3339) }

func reportCSV(rows ...string) []byte {
	return []byte(strings.Join(append([]string{reportHeader}, rows...), "\n") + "\n")
}

// reportRow builds a credential report row from the columns this plugin reads.
func reportRow(user, arn, pwEnabled, pwUsed, pwChanged, mfa, k1Active, k1Rotated, k1Used, k2Active, k2Rotated, k2Used, c1, c2 string) string {
	return strings.Join([]string{
		user, arn, rfc(800), pwEnabled, pwUsed, pwChanged, "N/A", mfa,
		k1Active, k1Rotated, k1Used, "N/A", "N/A",
		k2Active, k2Rotated, k2Used, "N/A", "N/A",
		c1, "N/A", c2, "N/A",
	}, ",")
}

func TestBundleContract_Users(t *testing.T) {
	dir := bundleDir(t, "user")
	data := bundleData(t, dir)

	report, err := ParseCredentialReport(reportCSV(
		reportRow(RootUserName, "arn:aws:iam::111111111111:root", "not_supported", "N/A", "not_supported", "true", "false", "N/A", "N/A", "false", "N/A", "N/A", "false", "false"),
		// bad: console without MFA, unused for 200 days; key 1 stale and unrotated; key 2 active too.
		reportRow("bad", "arn:aws:iam::111111111111:user/bad", "true", rfc(200), rfc(300), "false", "true", rfc(200), rfc(200), "true", rfc(10), rfc(1), "false", "false"),
		// good: no console password, no keys.
		reportRow("good", "arn:aws:iam::111111111111:user/good", "false", "N/A", "N/A", "false", "false", "N/A", "N/A", "false", "N/A", "N/A", "false", "false"),
	), nil)
	if err != nil {
		t.Fatal(err)
	}

	m := &mockIAM{
		listUsers: func(context.Context, *iam.ListUsersInput) (*iam.ListUsersOutput, error) {
			return &iam.ListUsersOutput{Users: []types.User{
				{UserName: aws.String("bad"), Arn: aws.String("arn:aws:iam::111111111111:user/bad")},
				{UserName: aws.String("good"), Arn: aws.String("arn:aws:iam::111111111111:user/good")},
				{UserName: aws.String("new"), Arn: aws.String("arn:aws:iam::111111111111:user/new")},
			}}, nil
		},
		listUserTags: func(_ context.Context, in *iam.ListUserTagsInput) (*iam.ListUserTagsOutput, error) {
			if aws.ToString(in.UserName) == "bad" {
				return &iam.ListUserTagsOutput{}, nil
			}
			return &iam.ListUserTagsOutput{Tags: []types.Tag{{Key: aws.String("Owner"), Value: aws.String("platform")}}}, nil
		},
		listAttachedUserPolicies: func(_ context.Context, in *iam.ListAttachedUserPoliciesInput) (*iam.ListAttachedUserPoliciesOutput, error) {
			if aws.ToString(in.UserName) == "bad" {
				return &iam.ListAttachedUserPoliciesOutput{AttachedPolicies: []types.AttachedPolicy{{PolicyArn: aws.String("arn:aws:iam::aws:policy/AdministratorAccess")}}}, nil
			}
			return &iam.ListAttachedUserPoliciesOutput{}, nil
		},
	}
	users, err := newTestFetcher(m).FetchUsers(context.Background(), testID, report)
	if err != nil {
		t.Fatal(err)
	}

	pe := NewPolicyEvaluator(hclog.NewNullLogger(), nil)
	got := map[string]evalSummary{}
	for _, u := range users {
		evs, err := pe.EvalUser(context.Background(), u, []string{dir}, data, map[string]string{"env": "test"})
		if err != nil {
			t.Fatalf("EvalUser %s: %v", u.UserName, err)
		}
		got[u.UserName] = summarise(t, evs, map[string]string{
			"provider": "aws", "type": "iam-user", "account_id": "111111111111",
			"user_name": u.UserName, "user_arn": u.UserArn, "resource_arn": u.UserArn, "env": "test",
		})
	}

	wantBad := []string{
		"access_key_not_rotated",
		"console_user_without_mfa",
		"direct_managed_policy_attachment",
		"missing_user_tag",
		"stale_access_key",
		"stale_console_password",
		"too_many_active_access_keys",
	}
	if bad := got["bad"]; bad.notSatisfied != 6 || bad.satisfied != 0 || !reflect.DeepEqual(bad.violations, wantBad) {
		t.Errorf("bad user: %+v, want 6 not satisfied with %v", bad, wantBad)
	}
	if good := got["good"]; good.satisfied != 6 || good.notSatisfied != 0 {
		t.Errorf("good user: %+v, want 6 satisfied", good)
	}
	// Not in the report: the four report-based checks skip, the other two run.
	if n := got["new"]; n.satisfied != 2 || n.notSatisfied != 0 {
		t.Errorf("new user: %+v, want 2 satisfied and 4 skipped", n)
	}
}

func TestBundleContract_Account(t *testing.T) {
	dir := bundleDir(t, "account")
	data := bundleData(t, dir)

	cases := map[string]struct {
		rootRow        string
		passwordPolicy *types.PasswordPolicy
		supportRole    bool
		wantViolations []string
		wantFailing    int
	}{
		"bad": {
			rootRow:        reportRow(RootUserName, "arn:aws:iam::111111111111:root", "not_supported", rfc(5), "not_supported", "false", "true", rfc(400), rfc(3), "false", "N/A", "N/A", "false", "false"),
			wantViolations: []string{"password_policy_missing", "root_access_key_active", "root_access_key_used_recently", "root_console_used_recently", "root_mfa_not_enabled", "support_role_missing"},
			wantFailing:    5,
		},
		"good": {
			rootRow: reportRow(RootUserName, "arn:aws:iam::111111111111:root", "not_supported", rfc(400), "not_supported", "true", "false", "N/A", "N/A", "false", "N/A", "N/A", "false", "false"),
			passwordPolicy: &types.PasswordPolicy{
				MinimumPasswordLength:   aws.Int32(14),
				PasswordReusePrevention: aws.Int32(24),
			},
			supportRole: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			report, err := ParseCredentialReport(reportCSV(tc.rootRow), nil)
			if err != nil {
				t.Fatal(err)
			}
			m := &mockIAM{
				listEntitiesForPolicy: func(context.Context, *iam.ListEntitiesForPolicyInput) (*iam.ListEntitiesForPolicyOutput, error) {
					if tc.supportRole {
						return &iam.ListEntitiesForPolicyOutput{PolicyRoles: []types.PolicyRole{{RoleName: aws.String("support")}}}, nil
					}
					return &iam.ListEntitiesForPolicyOutput{}, nil
				},
			}
			if tc.passwordPolicy != nil {
				m.getAccountPasswordPolicy = func(context.Context, *iam.GetAccountPasswordPolicyInput) (*iam.GetAccountPasswordPolicyOutput, error) {
					return &iam.GetAccountPasswordPolicyOutput{PasswordPolicy: tc.passwordPolicy}, nil
				}
			}
			acct, err := newTestFetcher(m).FetchAccount(context.Background(), testID, report)
			if err != nil {
				t.Fatal(err)
			}
			evs, err := NewPolicyEvaluator(hclog.NewNullLogger(), nil).EvalAccount(context.Background(), acct, []string{dir}, data, nil)
			if err != nil {
				t.Fatal(err)
			}
			s := summarise(t, evs, map[string]string{
				"type": "iam-account", "account_id": "111111111111", "resource_arn": "arn:aws:iam::111111111111:root",
			})
			if s.notSatisfied != tc.wantFailing || s.satisfied != 5-tc.wantFailing {
				t.Errorf("got %+v, want %d of 5 failing", s, tc.wantFailing)
			}
			if !reflect.DeepEqual(s.violations, tc.wantViolations) {
				t.Errorf("violations = %v, want %v", s.violations, tc.wantViolations)
			}
		})
	}
}

func TestBundleContract_RolesAndPolicies(t *testing.T) {
	roleDir := bundleDir(t, "role")
	policyDir := bundleDir(t, "managed-policy")

	trust := func(doc string) *string { return aws.String(url.PathEscape(doc)) }
	created := daysAgo(400)
	recent := daysAgo(2)
	m := &mockIAM{
		listRoles: func(context.Context, *iam.ListRolesInput) (*iam.ListRolesOutput, error) {
			return &iam.ListRolesOutput{Roles: []types.Role{{RoleName: aws.String("good")}, {RoleName: aws.String("bad")}}}, nil
		},
		getRole: func(_ context.Context, in *iam.GetRoleInput) (*iam.GetRoleOutput, error) {
			r := &types.Role{RoleName: in.RoleName, Arn: aws.String("arn:aws:iam::111111111111:role/" + aws.ToString(in.RoleName)), Path: aws.String("/"), CreateDate: &created}
			if aws.ToString(in.RoleName) == "good" {
				r.AssumeRolePolicyDocument = trust(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)
				r.RoleLastUsed = &types.RoleLastUsed{LastUsedDate: &recent}
			} else {
				r.AssumeRolePolicyDocument = trust(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"999999999999"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}`)
			}
			return &iam.GetRoleOutput{Role: r}, nil
		},
		listPolicies: func(context.Context, *iam.ListPoliciesInput) (*iam.ListPoliciesOutput, error) {
			return &iam.ListPoliciesOutput{Policies: []types.Policy{
				{PolicyName: aws.String("admin"), Arn: aws.String("arn:aws:iam::111111111111:policy/admin"), DefaultVersionId: aws.String("v1"), AttachmentCount: aws.Int32(1)},
				{PolicyName: aws.String("scoped"), Arn: aws.String("arn:aws:iam::111111111111:policy/scoped"), DefaultVersionId: aws.String("v1"), AttachmentCount: aws.Int32(1)},
			}}, nil
		},
		getPolicyVersion: func(_ context.Context, in *iam.GetPolicyVersionInput) (*iam.GetPolicyVersionOutput, error) {
			doc := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`
			if strings.HasSuffix(aws.ToString(in.PolicyArn), "/admin") {
				doc = `{"Version":"2012-10-17","Statement":{"Sid":"All","Effect":"Allow","Action":"*","Resource":"*"}}`
			}
			return &iam.GetPolicyVersionOutput{PolicyVersion: &types.PolicyVersion{Document: aws.String(url.PathEscape(doc))}}, nil
		},
	}
	f := newTestFetcher(m)
	pe := NewPolicyEvaluator(hclog.NewNullLogger(), nil)

	roles, err := f.FetchRoles(context.Background(), testID)
	if err != nil {
		t.Fatal(err)
	}
	roleData := bundleData(t, roleDir)
	for _, r := range roles {
		evs, err := pe.EvalRole(context.Background(), r, []string{roleDir}, roleData, nil)
		if err != nil {
			t.Fatal(err)
		}
		s := summarise(t, evs, map[string]string{"type": "iam-role", "role_arn": r.RoleArn, "resource_arn": r.RoleArn})
		switch r.RoleName {
		case "good":
			if s.satisfied != 2 || s.notSatisfied != 0 {
				t.Errorf("good role: %+v", s)
			}
		case "bad":
			want := []string{"role_never_used", "untrusted_account_principal", "wildcard_principal_without_condition"}
			if s.notSatisfied != 2 || !reflect.DeepEqual(s.violations, want) {
				t.Errorf("bad role: %+v, want %v", s, want)
			}
		}
	}

	policies, err := f.FetchManagedPolicies(context.Background(), testID)
	if err != nil {
		t.Fatal(err)
	}
	policyData := bundleData(t, policyDir)
	for _, p := range policies {
		evs, err := pe.EvalManagedPolicy(context.Background(), p, []string{policyDir}, policyData, nil)
		if err != nil {
			t.Fatal(err)
		}
		s := summarise(t, evs, map[string]string{"type": "iam-managed-policy", "policy_arn": p.PolicyArn})
		wantFail := p.PolicyName == "admin"
		if (s.notSatisfied == 1) != wantFail || len(evs) != 1 {
			t.Errorf("policy %s: %+v (want fail=%v)", p.PolicyName, s, wantFail)
		}
		if wantFail && !strings.HasPrefix(evs[0].GetTitle(), "Customer-managed IAM policies must not grant full administrative access [admin]") {
			t.Errorf("title = %q", evs[0].GetTitle())
		}
	}
}
