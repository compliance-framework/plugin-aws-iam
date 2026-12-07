package main

import (
	"reflect"
	"testing"

	"github.com/compliance-framework/agent/runner/proto"
)

func TestResolveBehaviorPaths_DefaultMapping(t *testing.T) {
	req := &proto.EvalRequest{PolicyPaths: []string{
		"ghcr.io/compliance-framework/plugin-aws-iam-account-policies:v0.1.0",
		"/bundles/plugin-aws-iam-user-policies/dist/bundle.tar.gz",
		"ghcr.io/compliance-framework/plugin-aws-iam-role-policies:v0.1.0",
		"ghcr.io/compliance-framework/plugin-aws-iam-managed-policy-policies:v0.1.0",
		"ghcr.io/example/some-other-bundle:v1",
	}}
	p, unmatched := resolveBehaviorPaths(req)
	checks := map[string][]string{
		"account":        p.account,
		"user":           p.user,
		"role":           p.role,
		"managed-policy": p.managedPolicy,
	}
	for name, got := range checks {
		if len(got) != 1 {
			t.Errorf("%s paths = %v, want exactly one", name, got)
		}
	}
	if !reflect.DeepEqual(unmatched, []string{"ghcr.io/example/some-other-bundle:v1"}) {
		t.Errorf("unmatched = %v", unmatched)
	}
}

func TestResolveBehaviorPaths_ConfiguredOverride(t *testing.T) {
	req := &proto.EvalRequest{
		PolicyPaths: []string{"/custom/my-iam-checks.tar.gz"},
		PolicyBehavior: map[string]*proto.StringList{
			"my-iam-checks": {Values: []string{"user"}},
		},
	}
	p, unmatched := resolveBehaviorPaths(req)
	if len(p.user) != 1 || len(p.account) != 0 || len(unmatched) != 0 {
		t.Errorf("paths = %+v unmatched = %v", p, unmatched)
	}
}

func TestSubjectTemplatesHaveIdentityLabels(t *testing.T) {
	for _, st := range subjectTemplates() {
		if len(st.IdentityLabelKeys) == 0 {
			t.Errorf("%s has no identity label keys", st.Name)
		}
		schema := map[string]bool{}
		for _, s := range st.LabelSchema {
			schema[s.Key] = true
		}
		for _, k := range st.IdentityLabelKeys {
			if !schema[k] {
				t.Errorf("%s identity key %s missing from label schema", st.Name, k)
			}
		}
	}
}
