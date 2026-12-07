package internal

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/hashicorp/go-hclog"
)

// mockIAM implements IAMClient. Unset funcs return empty, untruncated pages.
type mockIAM struct {
	generateCredentialReport func(context.Context, *iam.GenerateCredentialReportInput) (*iam.GenerateCredentialReportOutput, error)
	getCredentialReport      func(context.Context, *iam.GetCredentialReportInput) (*iam.GetCredentialReportOutput, error)
	getAccountPasswordPolicy func(context.Context, *iam.GetAccountPasswordPolicyInput) (*iam.GetAccountPasswordPolicyOutput, error)
	listEntitiesForPolicy    func(context.Context, *iam.ListEntitiesForPolicyInput) (*iam.ListEntitiesForPolicyOutput, error)
	listUsers                func(context.Context, *iam.ListUsersInput) (*iam.ListUsersOutput, error)
	listUserTags             func(context.Context, *iam.ListUserTagsInput) (*iam.ListUserTagsOutput, error)
	listAttachedUserPolicies func(context.Context, *iam.ListAttachedUserPoliciesInput) (*iam.ListAttachedUserPoliciesOutput, error)
	listUserPolicies         func(context.Context, *iam.ListUserPoliciesInput) (*iam.ListUserPoliciesOutput, error)
	listGroupsForUser        func(context.Context, *iam.ListGroupsForUserInput) (*iam.ListGroupsForUserOutput, error)
	listRoles                func(context.Context, *iam.ListRolesInput) (*iam.ListRolesOutput, error)
	getRole                  func(context.Context, *iam.GetRoleInput) (*iam.GetRoleOutput, error)
	listPolicies             func(context.Context, *iam.ListPoliciesInput) (*iam.ListPoliciesOutput, error)
	getPolicyVersion         func(context.Context, *iam.GetPolicyVersionInput) (*iam.GetPolicyVersionOutput, error)
}

func (m *mockIAM) GenerateCredentialReport(ctx context.Context, in *iam.GenerateCredentialReportInput, _ ...func(*iam.Options)) (*iam.GenerateCredentialReportOutput, error) {
	if m.generateCredentialReport == nil {
		return &iam.GenerateCredentialReportOutput{State: types.ReportStateTypeComplete}, nil
	}
	return m.generateCredentialReport(ctx, in)
}
func (m *mockIAM) GetCredentialReport(ctx context.Context, in *iam.GetCredentialReportInput, _ ...func(*iam.Options)) (*iam.GetCredentialReportOutput, error) {
	if m.getCredentialReport == nil {
		gen := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		return &iam.GetCredentialReportOutput{Content: []byte(sampleReport()), GeneratedTime: &gen}, nil
	}
	return m.getCredentialReport(ctx, in)
}
func (m *mockIAM) GetAccountPasswordPolicy(ctx context.Context, in *iam.GetAccountPasswordPolicyInput, _ ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error) {
	if m.getAccountPasswordPolicy == nil {
		return nil, &types.NoSuchEntityException{Message: aws.String("no password policy")}
	}
	return m.getAccountPasswordPolicy(ctx, in)
}
func (m *mockIAM) ListEntitiesForPolicy(ctx context.Context, in *iam.ListEntitiesForPolicyInput, _ ...func(*iam.Options)) (*iam.ListEntitiesForPolicyOutput, error) {
	if m.listEntitiesForPolicy == nil {
		return &iam.ListEntitiesForPolicyOutput{}, nil
	}
	return m.listEntitiesForPolicy(ctx, in)
}
func (m *mockIAM) ListUsers(ctx context.Context, in *iam.ListUsersInput, _ ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	if m.listUsers == nil {
		return &iam.ListUsersOutput{}, nil
	}
	return m.listUsers(ctx, in)
}
func (m *mockIAM) ListUserTags(ctx context.Context, in *iam.ListUserTagsInput, _ ...func(*iam.Options)) (*iam.ListUserTagsOutput, error) {
	if m.listUserTags == nil {
		return &iam.ListUserTagsOutput{}, nil
	}
	return m.listUserTags(ctx, in)
}
func (m *mockIAM) ListAttachedUserPolicies(ctx context.Context, in *iam.ListAttachedUserPoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error) {
	if m.listAttachedUserPolicies == nil {
		return &iam.ListAttachedUserPoliciesOutput{}, nil
	}
	return m.listAttachedUserPolicies(ctx, in)
}
func (m *mockIAM) ListUserPolicies(ctx context.Context, in *iam.ListUserPoliciesInput, _ ...func(*iam.Options)) (*iam.ListUserPoliciesOutput, error) {
	if m.listUserPolicies == nil {
		return &iam.ListUserPoliciesOutput{}, nil
	}
	return m.listUserPolicies(ctx, in)
}
func (m *mockIAM) ListGroupsForUser(ctx context.Context, in *iam.ListGroupsForUserInput, _ ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error) {
	if m.listGroupsForUser == nil {
		return &iam.ListGroupsForUserOutput{}, nil
	}
	return m.listGroupsForUser(ctx, in)
}
func (m *mockIAM) ListRoles(ctx context.Context, in *iam.ListRolesInput, _ ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	if m.listRoles == nil {
		return &iam.ListRolesOutput{}, nil
	}
	return m.listRoles(ctx, in)
}
func (m *mockIAM) GetRole(ctx context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	return m.getRole(ctx, in)
}
func (m *mockIAM) ListPolicies(ctx context.Context, in *iam.ListPoliciesInput, _ ...func(*iam.Options)) (*iam.ListPoliciesOutput, error) {
	if m.listPolicies == nil {
		return &iam.ListPoliciesOutput{}, nil
	}
	return m.listPolicies(ctx, in)
}
func (m *mockIAM) GetPolicyVersion(ctx context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	return m.getPolicyVersion(ctx, in)
}

type mockSTS struct {
	out *sts.GetCallerIdentityOutput
	err error
}

func (m *mockSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return m.out, m.err
}

var testID = Identity{AccountID: "111111111111", Partition: "aws"}

func newTestFetcher(client IAMClient) *DataFetcher {
	return &DataFetcher{
		logger: hclog.NewNullLogger(),
		config: &PluginConfig{Region: "us-east-1", CredentialReportTimeout: time.Minute},
		iam:    client,
		sts: &mockSTS{out: &sts.GetCallerIdentityOutput{
			Account: aws.String("111111111111"),
			Arn:     aws.String("arn:aws:sts::111111111111:assumed-role/ccf/agent"),
		}},
		sleep: func(context.Context, time.Duration) error { return nil },
	}
}

func testReport(t *testing.T) *CredentialReport {
	t.Helper()
	r, err := ParseCredentialReport([]byte(sampleReport()), nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFetchIdentity_PartitionFromArn(t *testing.T) {
	f := newTestFetcher(&mockIAM{})
	f.sts = &mockSTS{out: &sts.GetCallerIdentityOutput{
		Account: aws.String("111111111111"),
		Arn:     aws.String("arn:aws-us-gov:sts::111111111111:assumed-role/ccf/agent"),
	}}
	id, err := f.FetchIdentity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.Partition != "aws-us-gov" || id.AccountID != "111111111111" {
		t.Errorf("identity = %+v", id)
	}

	f.sts = &mockSTS{out: &sts.GetCallerIdentityOutput{}}
	if _, err := f.FetchIdentity(context.Background()); err == nil {
		t.Error("expected error for empty account")
	}
}

func TestFetchCredentialReport_WaitsUntilComplete(t *testing.T) {
	calls := 0
	m := &mockIAM{
		generateCredentialReport: func(context.Context, *iam.GenerateCredentialReportInput) (*iam.GenerateCredentialReportOutput, error) {
			calls++
			if calls < 3 {
				return &iam.GenerateCredentialReportOutput{State: types.ReportStateTypeInprogress}, nil
			}
			return &iam.GenerateCredentialReportOutput{State: types.ReportStateTypeComplete}, nil
		},
	}
	f := newTestFetcher(m)
	r, err := f.FetchCredentialReport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 3 || r.Root == nil || len(r.Users) != 2 {
		t.Errorf("calls=%d report=%+v", calls, r)
	}
}

func TestFetchCredentialReport_RetriesNotReady(t *testing.T) {
	gets := 0
	m := &mockIAM{
		getCredentialReport: func(context.Context, *iam.GetCredentialReportInput) (*iam.GetCredentialReportOutput, error) {
			gets++
			if gets == 1 {
				return nil, &types.CredentialReportNotReadyException{Message: aws.String("not ready")}
			}
			return &iam.GetCredentialReportOutput{Content: []byte(sampleReport())}, nil
		},
	}
	if _, err := newTestFetcher(m).FetchCredentialReport(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gets != 2 {
		t.Errorf("gets = %d, want 2", gets)
	}
}

func TestFetchCredentialReport_TimesOut(t *testing.T) {
	m := &mockIAM{
		generateCredentialReport: func(context.Context, *iam.GenerateCredentialReportInput) (*iam.GenerateCredentialReportOutput, error) {
			return &iam.GenerateCredentialReportOutput{State: types.ReportStateTypeStarted}, nil
		},
	}
	f := newTestFetcher(m)
	f.sleep = func(ctx context.Context, _ time.Duration) error { return context.DeadlineExceeded }
	if _, err := f.FetchCredentialReport(context.Background()); err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestFetchCredentialReport_OtherErrorFails(t *testing.T) {
	m := &mockIAM{
		getCredentialReport: func(context.Context, *iam.GetCredentialReportInput) (*iam.GetCredentialReportOutput, error) {
			return nil, errors.New("AccessDenied")
		},
	}
	if _, err := newTestFetcher(m).FetchCredentialReport(context.Background()); err == nil {
		t.Fatal("expected error")
	}
}

func TestFetchAccount_NoPasswordPolicyIsNotAnError(t *testing.T) {
	f := newTestFetcher(&mockIAM{})
	acct, err := f.FetchAccount(context.Background(), testID, testReport(t))
	if err != nil {
		t.Fatal(err)
	}
	if acct.PasswordPolicy != nil {
		t.Error("password policy should be nil")
	}
	if !acct.Root.MFAActive || acct.Root.AccessKey1Active {
		t.Errorf("root = %+v", acct.Root)
	}
	if acct.SupportPolicyArn != "arn:aws:iam::aws:policy/AWSSupportAccess" || len(acct.SupportPolicyRoleNames) != 0 {
		t.Errorf("support = %s %v", acct.SupportPolicyArn, acct.SupportPolicyRoleNames)
	}
	in, _ := acct.ToOPAInput()
	if v, ok := in["password_policy"]; !ok || v != nil {
		t.Errorf("password_policy must serialise as null, got %v (present=%v)", v, ok)
	}
}

func TestFetchAccount_PasswordPolicyAndSupportRoles(t *testing.T) {
	m := &mockIAM{
		getAccountPasswordPolicy: func(context.Context, *iam.GetAccountPasswordPolicyInput) (*iam.GetAccountPasswordPolicyOutput, error) {
			return &iam.GetAccountPasswordPolicyOutput{PasswordPolicy: &types.PasswordPolicy{
				MinimumPasswordLength:   aws.Int32(14),
				PasswordReusePrevention: aws.Int32(24),
				RequireSymbols:          true,
			}}, nil
		},
		listEntitiesForPolicy: func(_ context.Context, in *iam.ListEntitiesForPolicyInput) (*iam.ListEntitiesForPolicyOutput, error) {
			if in.EntityFilter != types.EntityTypeRole {
				t.Errorf("entity filter = %s", in.EntityFilter)
			}
			if in.Marker == nil {
				return &iam.ListEntitiesForPolicyOutput{
					PolicyRoles: []types.PolicyRole{{RoleName: aws.String("support-b")}},
					IsTruncated: true, Marker: aws.String("p2"),
				}, nil
			}
			return &iam.ListEntitiesForPolicyOutput{PolicyRoles: []types.PolicyRole{{RoleName: aws.String("support-a")}}}, nil
		},
	}
	acct, err := newTestFetcher(m).FetchAccount(context.Background(), testID, testReport(t))
	if err != nil {
		t.Fatal(err)
	}
	if acct.PasswordPolicy == nil || acct.PasswordPolicy.MinimumPasswordLength != 14 || acct.PasswordPolicy.PasswordReusePrevention != 24 || !acct.PasswordPolicy.RequireSymbols {
		t.Errorf("password policy = %+v", acct.PasswordPolicy)
	}
	if strings.Join(acct.SupportPolicyRoleNames, ",") != "support-a,support-b" {
		t.Errorf("support roles = %v", acct.SupportPolicyRoleNames)
	}
}

func TestFetchAccount_PasswordPolicyErrorIsReturned(t *testing.T) {
	m := &mockIAM{
		getAccountPasswordPolicy: func(context.Context, *iam.GetAccountPasswordPolicyInput) (*iam.GetAccountPasswordPolicyOutput, error) {
			return nil, errors.New("AccessDenied")
		},
	}
	if _, err := newTestFetcher(m).FetchAccount(context.Background(), testID, testReport(t)); err == nil {
		t.Fatal("expected error")
	}
}

func TestFetchUsers_Empty(t *testing.T) {
	users, err := newTestFetcher(&mockIAM{}).FetchUsers(context.Background(), testID, testReport(t))
	if err != nil || len(users) != 0 {
		t.Fatalf("users=%v err=%v", users, err)
	}
}

func TestFetchUsers_PaginatedMergedWithReport(t *testing.T) {
	m := &mockIAM{
		listUsers: func(_ context.Context, in *iam.ListUsersInput) (*iam.ListUsersOutput, error) {
			if in.Marker == nil {
				return &iam.ListUsersOutput{
					Users:       []types.User{{UserName: aws.String("alice"), Arn: aws.String("arn:aws:iam::111111111111:user/alice"), Path: aws.String("/")}},
					IsTruncated: true, Marker: aws.String("m1"),
				}, nil
			}
			return &iam.ListUsersOutput{Users: []types.User{
				{UserName: aws.String("bot"), Arn: aws.String("arn:aws:iam::111111111111:user/ci/bot"), Path: aws.String("/ci/")},
				{UserName: aws.String("newbie"), Arn: aws.String("arn:aws:iam::111111111111:user/newbie"), Path: aws.String("/")},
			}}, nil
		},
		listUserTags: func(_ context.Context, in *iam.ListUserTagsInput) (*iam.ListUserTagsOutput, error) {
			if aws.ToString(in.UserName) == "alice" {
				return &iam.ListUserTagsOutput{Tags: []types.Tag{{Key: aws.String("Owner"), Value: aws.String("platform")}}}, nil
			}
			return &iam.ListUserTagsOutput{}, nil
		},
		listAttachedUserPolicies: func(_ context.Context, in *iam.ListAttachedUserPoliciesInput) (*iam.ListAttachedUserPoliciesOutput, error) {
			if aws.ToString(in.UserName) == "alice" {
				return &iam.ListAttachedUserPoliciesOutput{AttachedPolicies: []types.AttachedPolicy{{PolicyArn: aws.String("arn:aws:iam::aws:policy/AdministratorAccess")}}}, nil
			}
			return &iam.ListAttachedUserPoliciesOutput{}, nil
		},
		listUserPolicies: func(_ context.Context, in *iam.ListUserPoliciesInput) (*iam.ListUserPoliciesOutput, error) {
			if aws.ToString(in.UserName) == "bot" {
				return &iam.ListUserPoliciesOutput{PolicyNames: []string{"inline-deploy"}}, nil
			}
			return &iam.ListUserPoliciesOutput{}, nil
		},
		listGroupsForUser: func(_ context.Context, in *iam.ListGroupsForUserInput) (*iam.ListGroupsForUserOutput, error) {
			return &iam.ListGroupsForUserOutput{Groups: []types.Group{{GroupName: aws.String("devs")}}}, nil
		},
	}
	users, err := newTestFetcher(m).FetchUsers(context.Background(), testID, testReport(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 {
		t.Fatalf("got %d users, want 3", len(users))
	}
	byName := map[string]UserContext{}
	for _, u := range users {
		byName[u.UserName] = u
	}
	alice := byName["alice"]
	if !alice.InCredentialReport || !alice.PasswordEnabled || alice.ActiveAccessKeyCount != 2 || len(alice.AccessKeys) != 2 {
		t.Errorf("alice = %+v", alice)
	}
	if alice.Tags["Owner"] != "platform" || len(alice.AttachedPolicyArns) != 1 || alice.GroupNames[0] != "devs" {
		t.Errorf("alice extras = %+v", alice)
	}
	if byName["bot"].InlinePolicyNames[0] != "inline-deploy" || byName["bot"].PasswordEnabled {
		t.Errorf("bot = %+v", byName["bot"])
	}
	newbie := byName["newbie"]
	if newbie.InCredentialReport || newbie.AccessKeys == nil || len(newbie.AccessKeys) != 0 {
		t.Errorf("newbie should be flagged as not in report with empty keys: %+v", newbie)
	}
}

func TestFetchUsers_PerUserErrorKeepsOthers(t *testing.T) {
	m := &mockIAM{
		listUsers: func(context.Context, *iam.ListUsersInput) (*iam.ListUsersOutput, error) {
			return &iam.ListUsersOutput{Users: []types.User{{UserName: aws.String("alice")}, {UserName: aws.String("bot")}}}, nil
		},
		listUserTags: func(_ context.Context, in *iam.ListUserTagsInput) (*iam.ListUserTagsOutput, error) {
			if aws.ToString(in.UserName) == "bot" {
				return nil, errors.New("throttled")
			}
			return &iam.ListUserTagsOutput{}, nil
		},
	}
	users, err := newTestFetcher(m).FetchUsers(context.Background(), testID, testReport(t))
	if err == nil {
		t.Fatal("expected joined error for bot")
	}
	if len(users) != 1 || users[0].UserName != "alice" {
		t.Errorf("users = %+v", users)
	}
}

func TestFetchRoles(t *testing.T) {
	trust := url.PathEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::222222222222:root"},"Action":"sts:AssumeRole"}]}`)
	used := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	m := &mockIAM{
		listRoles: func(_ context.Context, in *iam.ListRolesInput) (*iam.ListRolesOutput, error) {
			if in.Marker == nil {
				return &iam.ListRolesOutput{Roles: []types.Role{{RoleName: aws.String("deploy")}}, IsTruncated: true, Marker: aws.String("r2")}, nil
			}
			return &iam.ListRolesOutput{Roles: []types.Role{{RoleName: aws.String("AWSServiceRoleForSupport")}}}, nil
		},
		getRole: func(_ context.Context, in *iam.GetRoleInput) (*iam.GetRoleOutput, error) {
			name := aws.ToString(in.RoleName)
			r := &types.Role{RoleName: in.RoleName, Arn: aws.String("arn:aws:iam::111111111111:role/" + name), AssumeRolePolicyDocument: aws.String(trust), Path: aws.String("/")}
			if name == "deploy" {
				r.RoleLastUsed = &types.RoleLastUsed{LastUsedDate: &used, Region: aws.String("eu-west-1")}
				r.Tags = []types.Tag{{Key: aws.String("Owner"), Value: aws.String("platform")}}
			} else {
				r.Path = aws.String("/aws-service-role/support.amazonaws.com/")
			}
			return &iam.GetRoleOutput{Role: r}, nil
		},
	}
	roles, err := newTestFetcher(m).FetchRoles(context.Background(), testID)
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 2 {
		t.Fatalf("got %d roles", len(roles))
	}
	deploy := roles[0]
	if deploy.RoleName != "deploy" || deploy.IsServiceLinked || deploy.LastUsedDate == nil || *deploy.LastUsedDate != "2026-10-01T00:00:00Z" {
		t.Errorf("deploy = %+v", deploy)
	}
	if deploy.TrustPolicy.Statements[0].Principals["aws"][0] != "arn:aws:iam::222222222222:root" || deploy.Tags["Owner"] != "platform" {
		t.Errorf("deploy trust/tags = %+v", deploy)
	}
	if !roles[1].IsServiceLinked || roles[1].LastUsedDate != nil {
		t.Errorf("service-linked role = %+v", roles[1])
	}
}

func TestFetchRoles_BadTrustPolicyIsError(t *testing.T) {
	m := &mockIAM{
		listRoles: func(context.Context, *iam.ListRolesInput) (*iam.ListRolesOutput, error) {
			return &iam.ListRolesOutput{Roles: []types.Role{{RoleName: aws.String("broken")}}}, nil
		},
		getRole: func(_ context.Context, in *iam.GetRoleInput) (*iam.GetRoleOutput, error) {
			return &iam.GetRoleOutput{Role: &types.Role{RoleName: in.RoleName, AssumeRolePolicyDocument: aws.String("{bad")}}, nil
		},
	}
	roles, err := newTestFetcher(m).FetchRoles(context.Background(), testID)
	if err == nil || len(roles) != 0 {
		t.Fatalf("roles=%v err=%v", roles, err)
	}
}

func TestFetchManagedPolicies(t *testing.T) {
	m := &mockIAM{
		listPolicies: func(_ context.Context, in *iam.ListPoliciesInput) (*iam.ListPoliciesOutput, error) {
			if in.Scope != types.PolicyScopeTypeLocal {
				t.Errorf("scope = %s, want Local", in.Scope)
			}
			return &iam.ListPoliciesOutput{Policies: []types.Policy{{
				PolicyName: aws.String("admin"), Arn: aws.String("arn:aws:iam::111111111111:policy/admin"),
				DefaultVersionId: aws.String("v3"), AttachmentCount: aws.Int32(2),
			}}}, nil
		},
		getPolicyVersion: func(_ context.Context, in *iam.GetPolicyVersionInput) (*iam.GetPolicyVersionOutput, error) {
			if aws.ToString(in.VersionId) != "v3" {
				return nil, fmt.Errorf("wrong version %s", aws.ToString(in.VersionId))
			}
			doc := url.PathEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)
			return &iam.GetPolicyVersionOutput{PolicyVersion: &types.PolicyVersion{Document: aws.String(doc)}}, nil
		},
	}
	pols, err := newTestFetcher(m).FetchManagedPolicies(context.Background(), testID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pols) != 1 || pols[0].AttachmentCount != 2 || pols[0].Document.Statements[0].Actions[0] != "*" {
		t.Errorf("policies = %+v", pols)
	}
}
