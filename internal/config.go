package internal

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	defaultRegion                  = "us-east-1"
	defaultCredentialReportTimeout = 2 * time.Minute
)

// PluginConfig is the parsed agent configuration for the IAM plugin.
//
// IAM is a global service: one pass covers the whole account the credentials
// belong to. Region only selects the partition endpoint (aws, aws-us-gov,
// aws-cn), so a single region is used even when several are configured.
type PluginConfig struct {
	Region                  string
	Accounts                []string
	PolicyLabels            map[string]string
	CredentialReportTimeout time.Duration
}

// ParseConfig reads the agent's string map into a PluginConfig.
//
// Keys:
//   - region (optional): the region whose partition hosts IAM. Defaults to us-east-1.
//   - regions (optional): accepted for consistency with the other AWS plugins and the
//     CCF_PLUGINS_<PLUGIN>_CONFIG_REGIONS convention; the first entry is used when
//     region is not set.
//   - accounts (optional): comma-separated allowlist of account IDs. When set, the
//     plugin refuses to evaluate an account that is not listed.
//   - policy_labels (optional): JSON object of extra labels added to every Evidence.
//   - credential_report_timeout_seconds (optional): how long to wait for AWS to
//     build the credential report. Defaults to 120.
func ParseConfig(raw map[string]string) (*PluginConfig, error) {
	config := &PluginConfig{
		Region:                  defaultRegion,
		CredentialReportTimeout: defaultCredentialReportTimeout,
	}

	if v := strings.TrimSpace(raw["region"]); v != "" {
		config.Region = v
	} else if regions := splitList(raw["regions"]); len(regions) > 0 {
		config.Region = regions[0]
	}
	if strings.ContainsAny(config.Region, " \t") {
		return nil, fmt.Errorf("config key 'region' is invalid: %q", config.Region)
	}

	config.Accounts = splitList(raw["accounts"])
	for _, a := range config.Accounts {
		if !isAccountID(a) {
			return nil, fmt.Errorf("config key 'accounts' contains an invalid account ID: %q", a)
		}
	}

	if v := strings.TrimSpace(raw["policy_labels"]); v != "" {
		if err := json.Unmarshal([]byte(v), &config.PolicyLabels); err != nil {
			return nil, fmt.Errorf("could not parse policy_labels: %w", err)
		}
	}

	if v := strings.TrimSpace(raw["credential_report_timeout_seconds"]); v != "" {
		secs, err := strconv.Atoi(v)
		if err != nil || secs <= 0 {
			return nil, fmt.Errorf("config key 'credential_report_timeout_seconds' must be a positive integer, got %q", v)
		}
		config.CredentialReportTimeout = time.Duration(secs) * time.Second
	}

	return config, nil
}

// AccountAllowed reports whether accountID may be evaluated under the
// configured allowlist. An empty allowlist allows every account.
func (c *PluginConfig) AccountAllowed(accountID string) bool {
	if len(c.Accounts) == 0 {
		return true
	}
	for _, a := range c.Accounts {
		if a == accountID {
			return true
		}
	}
	return false
}

func splitList(v string) []string {
	var out []string
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func isAccountID(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
