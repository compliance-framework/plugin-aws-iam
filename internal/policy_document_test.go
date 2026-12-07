package internal

import (
	"net/url"
	"reflect"
	"testing"
)

func TestParsePolicyDocument_URLEncodedSingleStatement(t *testing.T) {
	raw := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`
	doc, err := ParsePolicyDocument(url.PathEscape(raw))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2012-10-17" || len(doc.Statements) != 1 {
		t.Fatalf("doc = %+v", doc)
	}
	s := doc.Statements[0]
	if !reflect.DeepEqual(s.Actions, []string{"*"}) || !reflect.DeepEqual(s.Resources, []string{"*"}) {
		t.Errorf("actions/resources not normalised: %+v", s)
	}
	if s.HasConditions || s.Conditions == nil {
		t.Errorf("conditions should be empty map: %+v", s.Conditions)
	}
	if s.NotActions == nil || s.Principals == nil {
		t.Error("absent lists/maps must be empty, not null, for Rego")
	}
}

func TestParsePolicyDocument_PlusSignIsNotSpace(t *testing.T) {
	// RFC 3986 encoding: a literal + must survive decoding.
	raw := `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::a+b/*"}]}`
	doc, err := ParsePolicyDocument(url.PathEscape(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Statements[0].Resources[0]; got != "arn:aws:s3:::a+b/*" {
		t.Errorf("resource = %q", got)
	}
}

func TestParsePolicyDocument_TrustPolicyPrincipals(t *testing.T) {
	raw := `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"},
		{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::222222222222:root","333333333333"],"Service":"ec2.amazonaws.com"},"Action":["sts:AssumeRole","sts:TagSession"]},
		{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:org/repo:*"}}}
	]}`
	doc, err := ParsePolicyDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Statements) != 3 {
		t.Fatalf("got %d statements", len(doc.Statements))
	}
	if !reflect.DeepEqual(doc.Statements[0].Principals, map[string][]string{"aws": {"*"}}) {
		t.Errorf("wildcard principal = %v", doc.Statements[0].Principals)
	}
	p := doc.Statements[1].Principals
	if len(p["aws"]) != 2 || !reflect.DeepEqual(p["service"], []string{"ec2.amazonaws.com"}) {
		t.Errorf("principal map = %v", p)
	}
	if !doc.Statements[2].HasConditions {
		t.Error("federated statement should have conditions")
	}
}

func TestParsePolicyDocument_EmptyAndInvalid(t *testing.T) {
	doc, err := ParsePolicyDocument("")
	if err != nil || len(doc.Statements) != 0 || doc.Statements == nil {
		t.Errorf("empty doc: %+v %v", doc, err)
	}
	for _, bad := range []string{"{not json", `{"Statement":[{"Action":5}]}`, "%zz"} {
		if _, err := ParsePolicyDocument(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}
