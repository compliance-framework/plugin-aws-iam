package internal

import (
	"context"
	"errors"
	"fmt"

	policyManager "github.com/compliance-framework/agent/policy-manager"
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/hashicorp/go-hclog"
)

const componentID = "common-components/aws-iam"

// PolicyEvaluator turns IAM contexts into Evidence by running policy bundles.
type PolicyEvaluator struct {
	logger         hclog.Logger
	stepActivities []*proto.Activity
}

// NewPolicyEvaluator returns a PolicyEvaluator.
func NewPolicyEvaluator(logger hclog.Logger, stepActivities []*proto.Activity) *PolicyEvaluator {
	return &PolicyEvaluator{logger: logger, stepActivities: stepActivities}
}

// EvalAccount evaluates account-level policies.
func (pe *PolicyEvaluator) EvalAccount(ctx context.Context, acct AccountContext, policyPaths []string, policyData map[string]interface{}, extraLabels map[string]string) ([]*proto.Evidence, error) {
	input, err := acct.ToOPAInput()
	if err != nil {
		return nil, fmt.Errorf("serialising account %s: %w", acct.AccountID, err)
	}
	inventoryID := fmt.Sprintf("aws-iam-account/%s", acct.AccountID)
	labels := MergeMaps(extraLabels, baseLabels(ResourceTypeAccount), map[string]string{
		"account_id":   acct.AccountID,
		"resource_arn": AccountRootArn(acct.Partition, acct.AccountID),
	})
	passwordPolicy := "absent"
	if acct.PasswordPolicy != nil {
		passwordPolicy = "present"
	}
	inventory := []*proto.InventoryItem{{
		Identifier: inventoryID,
		Type:       "iam-account",
		Title:      fmt.Sprintf("AWS Account IAM [%s]", acct.AccountID),
		Props: []*proto.Property{
			{Name: "account_id", Value: acct.AccountID},
			{Name: "partition", Value: acct.Partition},
			{Name: "password_policy", Value: passwordPolicy},
			{Name: "root_mfa_active", Value: fmt.Sprintf("%t", acct.Root.MFAActive)},
		},
		ImplementedComponents: []*proto.InventoryItemImplementedComponent{{Identifier: componentID}},
	}}
	return pe.runPolicies(ctx, policyPaths, input, labels, inventoryID, inventory, policyData, acct.AccountID)
}

// EvalUser evaluates per-user policies.
func (pe *PolicyEvaluator) EvalUser(ctx context.Context, user UserContext, policyPaths []string, policyData map[string]interface{}, extraLabels map[string]string) ([]*proto.Evidence, error) {
	input, err := user.ToOPAInput()
	if err != nil {
		return nil, fmt.Errorf("serialising user %s: %w", user.UserArn, err)
	}
	inventoryID := fmt.Sprintf("aws-iam-user/%s/%s", user.AccountID, user.UserName)
	labels := MergeMaps(extraLabels, baseLabels(ResourceTypeUser), map[string]string{
		"account_id":   user.AccountID,
		"user_name":    user.UserName,
		"user_arn":     user.UserArn,
		"resource_arn": user.UserArn,
	})
	inventory := []*proto.InventoryItem{{
		Identifier: inventoryID,
		Type:       "iam-user",
		Title:      fmt.Sprintf("IAM User [%s]", user.UserName),
		Props: []*proto.Property{
			{Name: "user_arn", Value: user.UserArn},
			{Name: "user_name", Value: user.UserName},
			{Name: "password_enabled", Value: fmt.Sprintf("%t", user.PasswordEnabled)},
			{Name: "mfa_active", Value: fmt.Sprintf("%t", user.MFAActive)},
			{Name: "active_access_key_count", Value: fmt.Sprintf("%d", user.ActiveAccessKeyCount)},
		},
		ImplementedComponents: []*proto.InventoryItemImplementedComponent{{Identifier: componentID}},
	}}
	return pe.runPolicies(ctx, policyPaths, input, labels, inventoryID, inventory, policyData, user.UserName)
}

// EvalRole evaluates per-role policies.
func (pe *PolicyEvaluator) EvalRole(ctx context.Context, role RoleContext, policyPaths []string, policyData map[string]interface{}, extraLabels map[string]string) ([]*proto.Evidence, error) {
	input, err := role.ToOPAInput()
	if err != nil {
		return nil, fmt.Errorf("serialising role %s: %w", role.RoleArn, err)
	}
	inventoryID := fmt.Sprintf("aws-iam-role/%s/%s", role.AccountID, role.RoleName)
	labels := MergeMaps(extraLabels, baseLabels(ResourceTypeRole), map[string]string{
		"account_id":   role.AccountID,
		"role_name":    role.RoleName,
		"role_arn":     role.RoleArn,
		"resource_arn": role.RoleArn,
	})
	inventory := []*proto.InventoryItem{{
		Identifier: inventoryID,
		Type:       "iam-role",
		Title:      fmt.Sprintf("IAM Role [%s]", role.RoleName),
		Props: []*proto.Property{
			{Name: "role_arn", Value: role.RoleArn},
			{Name: "role_name", Value: role.RoleName},
			{Name: "service_linked", Value: fmt.Sprintf("%t", role.IsServiceLinked)},
		},
		ImplementedComponents: []*proto.InventoryItemImplementedComponent{{Identifier: componentID}},
	}}
	return pe.runPolicies(ctx, policyPaths, input, labels, inventoryID, inventory, policyData, role.RoleName)
}

// EvalManagedPolicy evaluates customer-managed policy checks.
func (pe *PolicyEvaluator) EvalManagedPolicy(ctx context.Context, pol ManagedPolicyContext, policyPaths []string, policyData map[string]interface{}, extraLabels map[string]string) ([]*proto.Evidence, error) {
	input, err := pol.ToOPAInput()
	if err != nil {
		return nil, fmt.Errorf("serialising policy %s: %w", pol.PolicyArn, err)
	}
	inventoryID := fmt.Sprintf("aws-iam-managed-policy/%s/%s", pol.AccountID, pol.PolicyName)
	labels := MergeMaps(extraLabels, baseLabels(ResourceTypeManagedPolicy), map[string]string{
		"account_id":   pol.AccountID,
		"policy_name":  pol.PolicyName,
		"policy_arn":   pol.PolicyArn,
		"resource_arn": pol.PolicyArn,
	})
	inventory := []*proto.InventoryItem{{
		Identifier: inventoryID,
		Type:       "iam-policy",
		Title:      fmt.Sprintf("IAM Managed Policy [%s]", pol.PolicyName),
		Props: []*proto.Property{
			{Name: "policy_arn", Value: pol.PolicyArn},
			{Name: "policy_name", Value: pol.PolicyName},
			{Name: "default_version_id", Value: pol.DefaultVersionID},
			{Name: "attachment_count", Value: fmt.Sprintf("%d", pol.AttachmentCount)},
		},
		ImplementedComponents: []*proto.InventoryItemImplementedComponent{{Identifier: componentID}},
	}}
	return pe.runPolicies(ctx, policyPaths, input, labels, inventoryID, inventory, policyData, pol.PolicyName)
}

func (pe *PolicyEvaluator) runPolicies(
	ctx context.Context,
	policyPaths []string,
	input map[string]interface{},
	labels map[string]string,
	inventoryID string,
	inventory []*proto.InventoryItem,
	policyData map[string]interface{},
	titleSuffix string,
) ([]*proto.Evidence, error) {
	components := []*proto.Component{{
		Identifier:  componentID,
		Type:        "service",
		Title:       "AWS Identity and Access Management",
		Description: "AWS IAM controls who is authenticated and authorised to use resources in an AWS account: users, roles, groups, policies and account-level credential settings.",
		Purpose:     "To manage identities, credentials and permissions for access to AWS resources.",
	}}
	subjects := []*proto.Subject{
		{Type: proto.SubjectType_SUBJECT_TYPE_COMPONENT, Identifier: componentID},
		{Type: proto.SubjectType_SUBJECT_TYPE_INVENTORY_ITEM, Identifier: inventoryID},
	}
	actors := iamActors()

	var accumulatedErrors error
	evidences := make([]*proto.Evidence, 0)
	for _, policyPath := range policyPaths {
		processor := policyManager.NewPolicyProcessor(
			pe.logger,
			labels,
			subjects,
			components,
			inventory,
			actors,
			pe.stepActivities,
			policyData,
		)
		evidence, perr := processor.GenerateResults(ctx, policyPath, input)
		for _, ev := range evidence {
			ev.Title = fmt.Sprintf("%s [%s]", ev.GetTitle(), titleSuffix)
		}
		evidences = append(evidences, evidence...)
		if perr != nil {
			accumulatedErrors = errors.Join(accumulatedErrors, perr)
		}
	}
	return evidences, accumulatedErrors
}

func iamActors() []*proto.OriginActor {
	return []*proto.OriginActor{
		{
			Title: "The Continuous Compliance Framework",
			Type:  "assessment-platform",
			Links: []*proto.Link{{
				Href: "https://compliance-framework.github.io/docs/",
				Rel:  StringAddressed("reference"),
				Text: StringAddressed("The Continuous Compliance Framework"),
			}},
		},
		{
			Title: "Continuous Compliance Framework - AWS IAM Plugin",
			Type:  "tool",
			Links: []*proto.Link{{
				Href: "https://github.com/compliance-framework/plugin-aws-iam",
				Rel:  StringAddressed("reference"),
				Text: StringAddressed("The Continuous Compliance Framework AWS IAM Plugin"),
			}},
		},
	}
}

// baseLabels returns the stable identity labels for a resource type.
// SeededUUID derives the evidence UUID from ALL labels: changing any key breaks
// evidence continuity.
func baseLabels(resourceType string) map[string]string {
	return map[string]string{
		"provider": "aws",
		"type":     resourceType,
	}
}

// AccountRootArn is the ARN that identifies an account as a whole.
func AccountRootArn(partition, accountID string) string {
	return fmt.Sprintf("arn:%s:iam::%s:root", partition, accountID)
}
