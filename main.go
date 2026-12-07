package main

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/compliance-framework/agent/runner"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/compliance-framework/plugin-aws-iam/internal"
	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
)

// Behaviours select which subjects a policy bundle is evaluated against. A
// bundle path is matched by substring, so a bundle published as
// "plugin-aws-iam-user-policies" runs against users only. The agent config can
// override this mapping with policy_behavior.
const (
	behaviorAccount       = "account"
	behaviorUser          = "user"
	behaviorRole          = "role"
	behaviorManagedPolicy = "managed-policy"
)

var defaultBehaviorMapping = map[string][]string{
	"iam-account-policies":        {behaviorAccount},
	"iam-user-policies":           {behaviorUser},
	"iam-role-policies":           {behaviorRole},
	"iam-managed-policy-policies": {behaviorManagedPolicy},
}

type CompliancePlugin struct {
	logger     hclog.Logger
	config     *internal.PluginConfig
	policyData map[string]interface{}
}

func (l *CompliancePlugin) Configure(req *proto.ConfigureRequest) (*proto.ConfigureResponse, error) {
	parsedConfig, err := internal.ParseConfig(req.GetConfig())
	if err != nil {
		return nil, err
	}
	l.config = parsedConfig

	if req.GetPolicyData() != nil {
		l.policyData = req.GetPolicyData().AsMap()
	} else {
		l.policyData = nil
	}
	return &proto.ConfigureResponse{}, nil
}

func (l *CompliancePlugin) Init(req *proto.InitRequest, apiHelper runner.ApiHelper) (*proto.InitResponse, error) {
	return runner.InitWithSubjectsAndRisksFromPolicies(context.Background(), l.logger, req, apiHelper, subjectTemplates())
}

func subjectTemplates() []*proto.SubjectTemplate {
	return []*proto.SubjectTemplate{
		{
			Name:                internal.ResourceTypeAccount,
			Type:                proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			TitleTemplate:       "AWS Account IAM {{ .account_id }}",
			DescriptionTemplate: "Account-level IAM settings (root user, password policy, support access) of AWS account {{ .account_id }}.",
			PurposeTemplate:     "Represents an AWS account's identity and credential settings evaluated for compliance posture.",
			IdentityLabelKeys:   []string{"account_id"},
			LabelSchema: []*proto.SubjectLabelSchema{
				{Key: "account_id", Description: "AWS account ID"},
			},
		},
		{
			Name:                internal.ResourceTypeUser,
			Type:                proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			TitleTemplate:       "IAM User {{ .user_name }} in {{ .account_id }}",
			DescriptionTemplate: "AWS IAM user {{ .user_arn }}.",
			PurposeTemplate:     "Represents an AWS IAM user evaluated for credential hygiene and least-privilege compliance.",
			IdentityLabelKeys:   []string{"account_id", "user_arn"},
			LabelSchema: []*proto.SubjectLabelSchema{
				{Key: "account_id", Description: "AWS account ID"},
				{Key: "user_arn", Description: "IAM user ARN"},
				{Key: "user_name", Description: "IAM user name"},
			},
		},
		{
			Name:                internal.ResourceTypeRole,
			Type:                proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			TitleTemplate:       "IAM Role {{ .role_name }} in {{ .account_id }}",
			DescriptionTemplate: "AWS IAM role {{ .role_arn }}.",
			PurposeTemplate:     "Represents an AWS IAM role evaluated for trust-policy and usage compliance.",
			IdentityLabelKeys:   []string{"account_id", "role_arn"},
			LabelSchema: []*proto.SubjectLabelSchema{
				{Key: "account_id", Description: "AWS account ID"},
				{Key: "role_arn", Description: "IAM role ARN"},
				{Key: "role_name", Description: "IAM role name"},
			},
		},
		{
			Name:                internal.ResourceTypeManagedPolicy,
			Type:                proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			TitleTemplate:       "IAM Managed Policy {{ .policy_name }} in {{ .account_id }}",
			DescriptionTemplate: "Customer-managed IAM policy {{ .policy_arn }}.",
			PurposeTemplate:     "Represents a customer-managed IAM policy evaluated for least-privilege compliance.",
			IdentityLabelKeys:   []string{"account_id", "policy_arn"},
			LabelSchema: []*proto.SubjectLabelSchema{
				{Key: "account_id", Description: "AWS account ID"},
				{Key: "policy_arn", Description: "IAM policy ARN"},
				{Key: "policy_name", Description: "IAM policy name"},
			},
		},
	}
}

// behaviorPaths holds the policy paths for each subject type.
type behaviorPaths struct {
	account, user, role, managedPolicy []string
}

func resolveBehaviorPaths(request *proto.EvalRequest) (behaviorPaths, []string) {
	policyEval := request.WithDefaultPolicyBehavior(defaultBehaviorMapping)
	p := behaviorPaths{
		account:       policyEval.PolicyPathsForBehavior(behaviorAccount),
		user:          policyEval.PolicyPathsForBehavior(behaviorUser),
		role:          policyEval.PolicyPathsForBehavior(behaviorRole),
		managedPolicy: policyEval.PolicyPathsForBehavior(behaviorManagedPolicy),
	}
	var unmatched []string
	for _, path := range request.GetPolicyPaths() {
		if !slices.Contains(p.account, path) && !slices.Contains(p.user, path) &&
			!slices.Contains(p.role, path) && !slices.Contains(p.managedPolicy, path) {
			unmatched = append(unmatched, path)
		}
	}
	return p, unmatched
}

func (l *CompliancePlugin) Eval(request *proto.EvalRequest, apiHelper runner.ApiHelper) (*proto.EvalResponse, error) {
	ctx := context.Background()
	activities := make([]*proto.Activity, 0)

	if request == nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, fmt.Errorf("eval request is nil")
	}

	paths, unmatched := resolveBehaviorPaths(request)
	for _, path := range unmatched {
		// A bundle that matches no subject type would otherwise be skipped silently.
		l.logger.Warn("policy path matches no IAM subject type and will not be evaluated; name the bundle *iam-{account,user,role,managed-policy}-policies* or set policy_behavior", "path", path)
	}

	fetcher, err := internal.NewDataFetcher(ctx, l.logger, l.config)
	if err != nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, err
	}
	id, err := fetcher.FetchIdentity(ctx)
	if err != nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, err
	}
	if !l.config.AccountAllowed(id.AccountID) {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE},
			fmt.Errorf("credentials belong to account %s, which is not in the configured accounts allowlist", id.AccountID)
	}

	evaluator := internal.NewPolicyEvaluator(l.logger, activities)
	var allEvidences []*proto.Evidence
	var evalErrors error

	// The credential report feeds both the account (root user) and user checks.
	var report *internal.CredentialReport
	if len(paths.account) > 0 || len(paths.user) > 0 {
		report, err = fetcher.FetchCredentialReport(ctx)
		if err != nil {
			return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, fmt.Errorf("fetching credential report: %w", err)
		}
	}

	if len(paths.account) > 0 {
		acct, err := fetcher.FetchAccount(ctx, id, report)
		if err != nil {
			// A partial account context would mis-report (e.g. no support role
			// found because the lookup failed), so don't evaluate it.
			evalErrors = errors.Join(evalErrors, fmt.Errorf("fetching account %s: %w", id.AccountID, err))
		} else {
			evidences, err := evaluator.EvalAccount(ctx, acct, paths.account, l.policyData, l.config.PolicyLabels)
			allEvidences = append(allEvidences, evidences...)
			if err != nil {
				evalErrors = errors.Join(evalErrors, fmt.Errorf("evaluating account %s: %w", id.AccountID, err))
			}
		}
	}

	if len(paths.user) > 0 {
		users, err := fetcher.FetchUsers(ctx, id, report)
		if err != nil {
			evalErrors = errors.Join(evalErrors, fmt.Errorf("fetching users: %w", err))
		}
		for _, u := range users {
			evidences, err := evaluator.EvalUser(ctx, u, paths.user, l.policyData, l.config.PolicyLabels)
			allEvidences = append(allEvidences, evidences...)
			if err != nil {
				evalErrors = errors.Join(evalErrors, fmt.Errorf("evaluating user %s: %w", u.UserName, err))
			}
		}
	}

	if len(paths.role) > 0 {
		roles, err := fetcher.FetchRoles(ctx, id)
		if err != nil {
			evalErrors = errors.Join(evalErrors, fmt.Errorf("fetching roles: %w", err))
		}
		for _, r := range roles {
			evidences, err := evaluator.EvalRole(ctx, r, paths.role, l.policyData, l.config.PolicyLabels)
			allEvidences = append(allEvidences, evidences...)
			if err != nil {
				evalErrors = errors.Join(evalErrors, fmt.Errorf("evaluating role %s: %w", r.RoleName, err))
			}
		}
	}

	if len(paths.managedPolicy) > 0 {
		policies, err := fetcher.FetchManagedPolicies(ctx, id)
		if err != nil {
			evalErrors = errors.Join(evalErrors, fmt.Errorf("fetching managed policies: %w", err))
		}
		for _, p := range policies {
			evidences, err := evaluator.EvalManagedPolicy(ctx, p, paths.managedPolicy, l.policyData, l.config.PolicyLabels)
			allEvidences = append(allEvidences, evidences...)
			if err != nil {
				evalErrors = errors.Join(evalErrors, fmt.Errorf("evaluating policy %s: %w", p.PolicyName, err))
			}
		}
	}

	if err := apiHelper.CreateEvidence(ctx, allEvidences); err != nil {
		l.logger.Error("Error creating evidence", "error", err)
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, err
	}

	if evalErrors != nil {
		return &proto.EvalResponse{Status: proto.ExecutionStatus_FAILURE}, evalErrors
	}
	return &proto.EvalResponse{Status: proto.ExecutionStatus_SUCCESS}, nil
}

func main() {
	logger := hclog.New(&hclog.LoggerOptions{
		Level:      hclog.Debug,
		JSONFormat: true,
	})

	compliancePluginObj := &CompliancePlugin{logger: logger}
	logger.Debug("initiating plugin-aws-iam")

	goplugin.Serve(&goplugin.ServeConfig{
		HandshakeConfig: runner.HandshakeConfig,
		Plugins: map[string]goplugin.Plugin{
			"runner": &runner.RunnerV2GRPCPlugin{
				Impl: compliancePluginObj,
			},
		},
		GRPCServer: goplugin.DefaultGRPCServer,
	})
}
