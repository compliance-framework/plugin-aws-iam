package internal

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/hashicorp/go-hclog"
)

// IAMClient is the subset of the AWS IAM API used by DataFetcher.
type IAMClient interface {
	GenerateCredentialReport(ctx context.Context, params *iam.GenerateCredentialReportInput, optFns ...func(*iam.Options)) (*iam.GenerateCredentialReportOutput, error)
	GetCredentialReport(ctx context.Context, params *iam.GetCredentialReportInput, optFns ...func(*iam.Options)) (*iam.GetCredentialReportOutput, error)
	GetAccountPasswordPolicy(ctx context.Context, params *iam.GetAccountPasswordPolicyInput, optFns ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error)
	ListEntitiesForPolicy(ctx context.Context, params *iam.ListEntitiesForPolicyInput, optFns ...func(*iam.Options)) (*iam.ListEntitiesForPolicyOutput, error)
	ListUsers(ctx context.Context, params *iam.ListUsersInput, optFns ...func(*iam.Options)) (*iam.ListUsersOutput, error)
	ListUserTags(ctx context.Context, params *iam.ListUserTagsInput, optFns ...func(*iam.Options)) (*iam.ListUserTagsOutput, error)
	ListAttachedUserPolicies(ctx context.Context, params *iam.ListAttachedUserPoliciesInput, optFns ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error)
	ListUserPolicies(ctx context.Context, params *iam.ListUserPoliciesInput, optFns ...func(*iam.Options)) (*iam.ListUserPoliciesOutput, error)
	ListGroupsForUser(ctx context.Context, params *iam.ListGroupsForUserInput, optFns ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error)
	ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error)
	GetRole(ctx context.Context, params *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	ListPolicies(ctx context.Context, params *iam.ListPoliciesInput, optFns ...func(*iam.Options)) (*iam.ListPoliciesOutput, error)
	GetPolicyVersion(ctx context.Context, params *iam.GetPolicyVersionInput, optFns ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
}

// STSClient is the subset of the AWS STS API used by DataFetcher.
type STSClient interface {
	GetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// Identity is the account the configured credentials belong to.
type Identity struct {
	AccountID string
	Partition string
}

// perResourceConcurrency bounds the per-user and per-role IAM calls in flight.
// IAM's API rate limits are low; adaptive retry absorbs the rest.
const perResourceConcurrency = 4

// DataFetcher retrieves IAM data for the account the credentials belong to.
type DataFetcher struct {
	logger hclog.Logger
	config *PluginConfig
	iam    IAMClient
	sts    STSClient
	sleep  func(context.Context, time.Duration) error
}

// NewDataFetcher builds IAM and STS clients from the standard AWS credential
// chain, with adaptive retry for IAM's low rate limits.
func NewDataFetcher(ctx context.Context, logger hclog.Logger, cfg *PluginConfig) (*DataFetcher, error) {
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx,
		awsconfig.WithRegion(cfg.Region),
		awsconfig.WithRetryMode(aws.RetryModeAdaptive),
		awsconfig.WithRetryMaxAttempts(10),
	)
	if err != nil {
		return nil, fmt.Errorf("loading AWS config: %w", err)
	}
	return &DataFetcher{
		logger: logger,
		config: cfg,
		iam:    iam.NewFromConfig(awsCfg),
		sts:    sts.NewFromConfig(awsCfg),
		sleep:  sleepCtx,
	}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// FetchIdentity returns the account ID and partition of the caller.
func (df *DataFetcher) FetchIdentity(ctx context.Context) (Identity, error) {
	out, err := df.sts.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return Identity{}, fmt.Errorf("GetCallerIdentity: %w", err)
	}
	id := Identity{AccountID: aws.ToString(out.Account), Partition: arnPartition(df.config.Region)}
	if parts := strings.SplitN(aws.ToString(out.Arn), ":", 3); len(parts) == 3 && parts[1] != "" {
		id.Partition = parts[1]
	}
	if id.AccountID == "" {
		return Identity{}, fmt.Errorf("GetCallerIdentity returned no account ID")
	}
	return id, nil
}

// FetchCredentialReport asks IAM to build the credential report, waits for it
// and parses it. IAM reuses a report for up to four hours, so this is usually
// immediate.
func (df *DataFetcher) FetchCredentialReport(ctx context.Context) (*CredentialReport, error) {
	ctx, cancel := context.WithTimeout(ctx, df.config.CredentialReportTimeout)
	defer cancel()

	backoff := time.Second
	for attempt := 1; ; attempt++ {
		gen, err := df.iam.GenerateCredentialReport(ctx, &iam.GenerateCredentialReportInput{})
		if err != nil {
			return nil, fmt.Errorf("GenerateCredentialReport: %w", err)
		}
		if gen.State == types.ReportStateTypeComplete {
			out, err := df.iam.GetCredentialReport(ctx, &iam.GetCredentialReportInput{})
			if err == nil {
				return ParseCredentialReport(out.Content, out.GeneratedTime)
			}
			var notReady *types.CredentialReportNotReadyException
			var expired *types.CredentialReportExpiredException
			var notPresent *types.CredentialReportNotPresentException
			if !errors.As(err, &notReady) && !errors.As(err, &expired) && !errors.As(err, &notPresent) {
				return nil, fmt.Errorf("GetCredentialReport: %w", err)
			}
		}
		df.logger.Debug("waiting for IAM credential report", "state", string(gen.State), "attempt", attempt)
		if err := df.sleep(ctx, backoff); err != nil {
			return nil, fmt.Errorf("credential report not ready after %s: %w", df.config.CredentialReportTimeout, err)
		}
		if backoff < 10*time.Second {
			backoff *= 2
		}
	}
}

// FetchAccount builds the account-level context.
func (df *DataFetcher) FetchAccount(ctx context.Context, id Identity, report *CredentialReport) (AccountContext, error) {
	acct := AccountContext{
		ResourceType:                ResourceTypeAccount,
		AccountID:                   id.AccountID,
		Partition:                   id.Partition,
		CredentialReportGeneratedAt: report.GeneratedAt,
		SupportPolicyArn:            fmt.Sprintf("arn:%s:iam::aws:policy/AWSSupportAccess", id.Partition),
		SupportPolicyRoleNames:      []string{},
	}
	if r := report.Root; r != nil {
		acct.Root = RootAccountContext{
			MFAActive:              r.MFAActive,
			PasswordLastUsed:       r.PasswordLastUsed,
			AccessKey1Active:       r.AccessKey1Active,
			AccessKey1LastUsedDate: r.AccessKey1LastUsed,
			AccessKey2Active:       r.AccessKey2Active,
			AccessKey2LastUsedDate: r.AccessKey2LastUsed,
			Cert1Active:            r.Cert1Active,
			Cert2Active:            r.Cert2Active,
		}
	}

	var errs error
	pp, err := df.iam.GetAccountPasswordPolicy(ctx, &iam.GetAccountPasswordPolicyInput{})
	var noSuchEntity *types.NoSuchEntityException
	switch {
	case err == nil && pp.PasswordPolicy != nil:
		p := pp.PasswordPolicy
		acct.PasswordPolicy = &PasswordPolicyContext{
			MinimumPasswordLength:      int(aws.ToInt32(p.MinimumPasswordLength)),
			PasswordReusePrevention:    int(aws.ToInt32(p.PasswordReusePrevention)),
			MaxPasswordAge:             int(aws.ToInt32(p.MaxPasswordAge)),
			ExpirePasswords:            p.ExpirePasswords,
			HardExpiry:                 aws.ToBool(p.HardExpiry),
			AllowUsersToChangePassword: p.AllowUsersToChangePassword,
			RequireSymbols:             p.RequireSymbols,
			RequireNumbers:             p.RequireNumbers,
			RequireUppercaseCharacters: p.RequireUppercaseCharacters,
			RequireLowercaseCharacters: p.RequireLowercaseCharacters,
		}
	case err == nil, errors.As(err, &noSuchEntity):
		// No password policy is a finding for the policies, not a fetch error.
		acct.PasswordPolicy = nil
	default:
		errs = errors.Join(errs, fmt.Errorf("GetAccountPasswordPolicy: %w", err))
	}

	roles, err := df.rolesWithPolicy(ctx, acct.SupportPolicyArn)
	if err != nil {
		errs = errors.Join(errs, err)
	}
	acct.SupportPolicyRoleNames = roles
	return acct, errs
}

func (df *DataFetcher) rolesWithPolicy(ctx context.Context, policyArn string) ([]string, error) {
	names := []string{}
	var marker *string
	for {
		out, err := df.iam.ListEntitiesForPolicy(ctx, &iam.ListEntitiesForPolicyInput{
			PolicyArn:    aws.String(policyArn),
			EntityFilter: types.EntityTypeRole,
			Marker:       marker,
		})
		if err != nil {
			return names, fmt.Errorf("ListEntitiesForPolicy %s: %w", policyArn, err)
		}
		for _, r := range out.PolicyRoles {
			names = append(names, aws.ToString(r.RoleName))
		}
		if !out.IsTruncated {
			break
		}
		marker = out.Marker
	}
	sort.Strings(names)
	return names, nil
}

// FetchUsers returns one context per IAM user, merged with the user's row of
// the credential report. Users that fail to load are left out and their errors
// returned alongside the users that did load.
func (df *DataFetcher) FetchUsers(ctx context.Context, id Identity, report *CredentialReport) ([]UserContext, error) {
	var users []types.User
	var marker *string
	for {
		out, err := df.iam.ListUsers(ctx, &iam.ListUsersInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("ListUsers: %w", err)
		}
		users = append(users, out.Users...)
		if !out.IsTruncated {
			break
		}
		marker = out.Marker
	}

	return forEachConcurrent(ctx, users, func(ctx context.Context, u types.User) (UserContext, error) {
		return df.buildUser(ctx, id, report, u)
	})
}

func (df *DataFetcher) buildUser(ctx context.Context, id Identity, report *CredentialReport, u types.User) (UserContext, error) {
	name := aws.ToString(u.UserName)
	uc := UserContext{
		ResourceType:                ResourceTypeUser,
		AccountID:                   id.AccountID,
		UserName:                    name,
		UserArn:                     aws.ToString(u.Arn),
		UserID:                      aws.ToString(u.UserId),
		Path:                        aws.ToString(u.Path),
		CreateDate:                  formatTime(u.CreateDate),
		AccessKeys:                  []AccessKeyContext{},
		AttachedPolicyArns:          []string{},
		InlinePolicyNames:           []string{},
		GroupNames:                  []string{},
		Tags:                        map[string]string{},
		CredentialReportGeneratedAt: report.GeneratedAt,
	}

	if row, ok := report.Users[name]; ok {
		uc.InCredentialReport = true
		uc.PasswordEnabled = row.PasswordEnabled
		uc.PasswordLastUsed = row.PasswordLastUsed
		uc.PasswordLastChanged = row.PasswordLastChanged
		uc.MFAActive = row.MFAActive
		uc.AccessKeys = []AccessKeyContext{
			{Slot: 1, Active: row.AccessKey1Active, LastRotated: row.AccessKey1Rotated, LastUsedDate: row.AccessKey1LastUsed},
			{Slot: 2, Active: row.AccessKey2Active, LastRotated: row.AccessKey2Rotated, LastUsedDate: row.AccessKey2LastUsed},
		}
		for _, k := range uc.AccessKeys {
			if k.Active {
				uc.ActiveAccessKeyCount++
			}
		}
	} else {
		df.logger.Debug("user not in credential report yet", "user", name)
	}

	var marker *string
	for {
		out, err := df.iam.ListUserTags(ctx, &iam.ListUserTagsInput{UserName: aws.String(name), Marker: marker})
		if err != nil {
			return uc, fmt.Errorf("ListUserTags %s: %w", name, err)
		}
		for _, t := range out.Tags {
			uc.Tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
		}
		if !out.IsTruncated {
			break
		}
		marker = out.Marker
	}

	marker = nil
	for {
		out, err := df.iam.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: aws.String(name), Marker: marker})
		if err != nil {
			return uc, fmt.Errorf("ListAttachedUserPolicies %s: %w", name, err)
		}
		for _, p := range out.AttachedPolicies {
			uc.AttachedPolicyArns = append(uc.AttachedPolicyArns, aws.ToString(p.PolicyArn))
		}
		if !out.IsTruncated {
			break
		}
		marker = out.Marker
	}

	marker = nil
	for {
		out, err := df.iam.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: aws.String(name), Marker: marker})
		if err != nil {
			return uc, fmt.Errorf("ListUserPolicies %s: %w", name, err)
		}
		uc.InlinePolicyNames = append(uc.InlinePolicyNames, out.PolicyNames...)
		if !out.IsTruncated {
			break
		}
		marker = out.Marker
	}

	marker = nil
	for {
		out, err := df.iam.ListGroupsForUser(ctx, &iam.ListGroupsForUserInput{UserName: aws.String(name), Marker: marker})
		if err != nil {
			return uc, fmt.Errorf("ListGroupsForUser %s: %w", name, err)
		}
		for _, g := range out.Groups {
			uc.GroupNames = append(uc.GroupNames, aws.ToString(g.GroupName))
		}
		if !out.IsTruncated {
			break
		}
		marker = out.Marker
	}

	sort.Strings(uc.AttachedPolicyArns)
	sort.Strings(uc.InlinePolicyNames)
	sort.Strings(uc.GroupNames)
	return uc, nil
}

// FetchRoles returns one context per IAM role, including service-linked roles
// (flagged, so policies can skip them).
func (df *DataFetcher) FetchRoles(ctx context.Context, id Identity) ([]RoleContext, error) {
	var roles []types.Role
	var marker *string
	for {
		out, err := df.iam.ListRoles(ctx, &iam.ListRolesInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("ListRoles: %w", err)
		}
		roles = append(roles, out.Roles...)
		if !out.IsTruncated {
			break
		}
		marker = out.Marker
	}

	return forEachConcurrent(ctx, roles, func(ctx context.Context, listed types.Role) (RoleContext, error) {
		name := aws.ToString(listed.RoleName)
		// ListRoles omits RoleLastUsed and Tags; GetRole has both.
		out, err := df.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
		if err != nil {
			return RoleContext{}, fmt.Errorf("GetRole %s: %w", name, err)
		}
		r := out.Role
		if r == nil {
			return RoleContext{}, fmt.Errorf("GetRole %s: empty response", name)
		}
		trust, err := ParsePolicyDocument(aws.ToString(r.AssumeRolePolicyDocument))
		if err != nil {
			return RoleContext{}, fmt.Errorf("role %s trust policy: %w", name, err)
		}
		rc := RoleContext{
			ResourceType:    ResourceTypeRole,
			AccountID:       id.AccountID,
			RoleName:        name,
			RoleArn:         aws.ToString(r.Arn),
			RoleID:          aws.ToString(r.RoleId),
			Path:            aws.ToString(r.Path),
			CreateDate:      formatTime(r.CreateDate),
			IsServiceLinked: strings.HasPrefix(aws.ToString(r.Path), "/aws-service-role/"),
			TrustPolicy:     trust,
			Tags:            map[string]string{},
		}
		if lu := r.RoleLastUsed; lu != nil {
			rc.LastUsedDate = formatTime(lu.LastUsedDate)
			rc.LastUsedRegion = lu.Region
		}
		for _, t := range r.Tags {
			rc.Tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
		}
		return rc, nil
	})
}

// FetchManagedPolicies returns one context per customer-managed policy, with
// its default version's document.
func (df *DataFetcher) FetchManagedPolicies(ctx context.Context, id Identity) ([]ManagedPolicyContext, error) {
	var policies []types.Policy
	var marker *string
	for {
		out, err := df.iam.ListPolicies(ctx, &iam.ListPoliciesInput{Scope: types.PolicyScopeTypeLocal, Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("ListPolicies: %w", err)
		}
		policies = append(policies, out.Policies...)
		if !out.IsTruncated {
			break
		}
		marker = out.Marker
	}

	return forEachConcurrent(ctx, policies, func(ctx context.Context, p types.Policy) (ManagedPolicyContext, error) {
		arn := aws.ToString(p.Arn)
		out, err := df.iam.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: p.Arn, VersionId: p.DefaultVersionId})
		if err != nil {
			return ManagedPolicyContext{}, fmt.Errorf("GetPolicyVersion %s: %w", arn, err)
		}
		var docText string
		if out.PolicyVersion != nil {
			docText = aws.ToString(out.PolicyVersion.Document)
		}
		doc, err := ParsePolicyDocument(docText)
		if err != nil {
			return ManagedPolicyContext{}, fmt.Errorf("policy %s document: %w", arn, err)
		}
		return ManagedPolicyContext{
			ResourceType:     ResourceTypeManagedPolicy,
			AccountID:        id.AccountID,
			PolicyName:       aws.ToString(p.PolicyName),
			PolicyArn:        arn,
			PolicyID:         aws.ToString(p.PolicyId),
			Path:             aws.ToString(p.Path),
			DefaultVersionID: aws.ToString(p.DefaultVersionId),
			AttachmentCount:  int(aws.ToInt32(p.AttachmentCount)),
			CreateDate:       formatTime(p.CreateDate),
			UpdateDate:       formatTime(p.UpdateDate),
			Document:         doc,
		}, nil
	})
}

// forEachConcurrent maps fn over items with bounded concurrency, keeping the
// input order. Items whose fn fails are dropped from the result and their
// errors joined.
func forEachConcurrent[T any, R any](ctx context.Context, items []T, fn func(context.Context, T) (R, error)) ([]R, error) {
	results := make([]R, len(items))
	errs := make([]error, len(items))
	sem := make(chan struct{}, perResourceConcurrency)
	var wg sync.WaitGroup
	for i, item := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, item T) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i], errs[i] = fn(ctx, item)
		}(i, item)
	}
	wg.Wait()

	out := make([]R, 0, len(items))
	var joined error
	for i := range items {
		if errs[i] != nil {
			joined = errors.Join(joined, errs[i])
			continue
		}
		out = append(out, results[i])
	}
	return out, joined
}
