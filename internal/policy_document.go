package internal

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// PolicyDocument is an IAM policy document normalised for Rego: every field
// that IAM allows as a string or a list is always a list, principal keys are
// lower-cased, and a bare "Principal": "*" becomes {"aws": ["*"]}.
type PolicyDocument struct {
	Version    string            `json:"version"`
	Statements []PolicyStatement `json:"statements"`
}

// PolicyStatement is one normalised statement.
type PolicyStatement struct {
	Sid           string              `json:"sid"`
	Effect        string              `json:"effect"`
	Actions       []string            `json:"actions"`
	NotActions    []string            `json:"not_actions"`
	Resources     []string            `json:"resources"`
	NotResources  []string            `json:"not_resources"`
	Principals    map[string][]string `json:"principals"`
	NotPrincipals map[string][]string `json:"not_principals"`
	Conditions    map[string]any      `json:"conditions"`
	HasConditions bool                `json:"has_conditions"`
}

type rawStatement struct {
	Sid          string          `json:"Sid"`
	Effect       string          `json:"Effect"`
	Action       json.RawMessage `json:"Action"`
	NotAction    json.RawMessage `json:"NotAction"`
	Resource     json.RawMessage `json:"Resource"`
	NotResource  json.RawMessage `json:"NotResource"`
	Principal    json.RawMessage `json:"Principal"`
	NotPrincipal json.RawMessage `json:"NotPrincipal"`
	Condition    map[string]any  `json:"Condition"`
}

// ParsePolicyDocument decodes a policy document as IAM returns it: URL-encoded
// JSON from GetRole and GetPolicyVersion, or plain JSON.
func ParsePolicyDocument(doc string) (PolicyDocument, error) {
	out := PolicyDocument{Statements: []PolicyStatement{}}
	doc = strings.TrimSpace(doc)
	if doc == "" {
		return out, nil
	}
	if !strings.HasPrefix(doc, "{") {
		decoded, err := url.PathUnescape(doc)
		if err != nil {
			return out, fmt.Errorf("url-decoding policy document: %w", err)
		}
		doc = decoded
	}

	var raw struct {
		Version   string          `json:"Version"`
		Statement json.RawMessage `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(doc), &raw); err != nil {
		return out, fmt.Errorf("parsing policy document: %w", err)
	}
	out.Version = raw.Version

	var stmts []rawStatement
	if len(raw.Statement) > 0 {
		if raw.Statement[0] == '[' {
			if err := json.Unmarshal(raw.Statement, &stmts); err != nil {
				return out, fmt.Errorf("parsing Statement list: %w", err)
			}
		} else {
			var one rawStatement
			if err := json.Unmarshal(raw.Statement, &one); err != nil {
				return out, fmt.Errorf("parsing Statement: %w", err)
			}
			stmts = []rawStatement{one}
		}
	}

	for i, s := range stmts {
		st := PolicyStatement{Sid: s.Sid, Effect: s.Effect, Conditions: s.Condition}
		var err error
		if st.Actions, err = stringOrList(s.Action); err != nil {
			return out, fmt.Errorf("statement %d Action: %w", i, err)
		}
		if st.NotActions, err = stringOrList(s.NotAction); err != nil {
			return out, fmt.Errorf("statement %d NotAction: %w", i, err)
		}
		if st.Resources, err = stringOrList(s.Resource); err != nil {
			return out, fmt.Errorf("statement %d Resource: %w", i, err)
		}
		if st.NotResources, err = stringOrList(s.NotResource); err != nil {
			return out, fmt.Errorf("statement %d NotResource: %w", i, err)
		}
		if st.Principals, err = principalMap(s.Principal); err != nil {
			return out, fmt.Errorf("statement %d Principal: %w", i, err)
		}
		if st.NotPrincipals, err = principalMap(s.NotPrincipal); err != nil {
			return out, fmt.Errorf("statement %d NotPrincipal: %w", i, err)
		}
		if st.Conditions == nil {
			st.Conditions = map[string]any{}
		}
		st.HasConditions = len(st.Conditions) > 0
		out.Statements = append(out.Statements, st)
	}
	return out, nil
}

func stringOrList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return []string{}, nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		return []string{s}, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func principalMap(raw json.RawMessage) (map[string][]string, error) {
	out := map[string][]string{}
	if len(raw) == 0 || string(raw) == "null" {
		return out, nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		// "Principal": "*" is the same as {"AWS": "*"}.
		out["aws"] = []string{s}
		return out, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals, err := stringOrList(m[k])
		if err != nil {
			return nil, fmt.Errorf("principal %s: %w", k, err)
		}
		out[strings.ToLower(k)] = vals
	}
	return out, nil
}
