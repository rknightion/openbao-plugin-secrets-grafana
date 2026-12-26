package grafanasecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	rolePrefix = "role/"

	typeServiceAccount = "service_account_token"
	typeAccessPolicy   = "access_policy_token"

	defaultTTL = time.Hour
)

var (
	basicRoles       = []string{"None", "Viewer", "Editor", "Admin"}
	escapeScopes     = []string{"accesspolicies:write", "stack-service-accounts:write"}
	accountFields    = []string{"service_account", "basic_role", "rbac_roles", "teams", "stack", "allowed_stacks"}
	policyFields     = []string{"access_policy", "scopes", "realms", "allowed_subnets", "region"}
	digitsOnly       = regexp.MustCompile(`^[0-9]+$`)
	realmTypes       = []string{"org", "stack"}
	realmDescription = `Where the access policy applies: a JSON list such as [{"type":"stack","identifier":"123456"}]. type is org or stack. identifier is the numeric ID, or for a stack also its slug. A realm can also have labelPolicies, a list of {"selector":"{env=\"dev\"}"}.`
)

type realm struct {
	Type          string        `json:"type"`
	Identifier    string        `json:"identifier"`
	LabelPolicies []labelPolicy `json:"labelPolicies,omitempty"`
}

type labelPolicy struct {
	Selector string `json:"selector"`
}

type role struct {
	Type           string   `json:"credential_type"`
	ServiceAccount string   `json:"service_account,omitempty"`
	BasicRole      string   `json:"basic_role,omitempty"`
	RBACRoles      []string `json:"rbac_roles,omitempty"`
	Teams          []string `json:"teams,omitempty"`
	Stack          string   `json:"stack,omitempty"`
	AllowedStacks  []string `json:"allowed_stacks,omitempty"`
	AccessPolicy   string   `json:"access_policy,omitempty"`
	Scopes         []string `json:"scopes,omitempty"`
	Realms         []realm  `json:"realms,omitempty"`
	AllowedSubnets []string `json:"allowed_subnets,omitempty"`
	Region         string   `json:"region,omitempty"`
	TTL            int64    `json:"ttl"`
	MaxTTL         int64    `json:"max_ttl"`
}

func getRole(ctx context.Context, s logical.Storage, name string) (*role, error) {
	return getJSON[role](ctx, s, rolePrefix+name)
}

// attached returns the name of the existing identity the role uses, or "" if it
// creates one for each lease.
func (r *role) attached() string {
	if r.Type == typeAccessPolicy {
		return r.AccessPolicy
	}

	return r.ServiceAccount
}

// target checks the role against the config, which may have been written after
// it, and says where its credentials live.
func (r *role) target(cfg *config) (target, error) {
	if r.Type == typeAccessPolicy {
		if cfg.Mode != modeCloud {
			return target{}, badRequest("access policies exist only in Grafana Cloud: this mount is in %s mode, and %s needs %s mode", cfg.Mode, typeAccessPolicy, modeCloud)
		}

		region := r.Region
		if region == "" {
			region = cfg.Region
		}

		if region == "" {
			return target{}, badRequest("region is required, in the role or in config")
		}

		return target{Type: r.Type, Region: region}, nil
	}

	if cfg.Mode == modeCloud && r.Stack == "" && len(r.AllowedStacks) == 0 {
		return target{}, badRequest("stack is required in %s mode unless allowed_stacks is set", modeCloud)
	}

	if cfg.Mode == modeGrafana && (r.Stack != "" || len(r.AllowedStacks) > 0) {
		return target{}, badRequest("stack and allowed_stacks are only for %s mode", modeCloud)
	}

	return target{Type: r.Type, Stack: r.Stack}, nil
}

func (b *backend) pathRole() *framework.Path {
	return &framework.Path{
		Pattern: rolePrefix + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {Type: framework.TypeString, Description: "Name of the role."},
			"credential_type": {
				Type:          framework.TypeString,
				Default:       typeServiceAccount,
				AllowedValues: []any{typeServiceAccount, typeAccessPolicy},
				Description:   "service_account_token (default), or access_policy_token in cloud mode.",
			},
			"service_account": {
				Type:        framework.TypeString,
				Description: "Name of an existing service account to issue tokens for.",
			},
			"basic_role": {
				Type:          framework.TypeString,
				AllowedValues: []any{"None", "Viewer", "Editor", "Admin"},
				Description:   "Create a service account with this basic role for each lease.",
			},
			"rbac_roles": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Names of existing RBAC roles to give the created service account, such as fixed:reports:reader. Needs Grafana Enterprise or Cloud.",
			},
			"teams": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Names of existing teams that the created service account joins.",
			},
			"stack": {
				Type:        framework.TypeString,
				Description: "Cloud mode only. Default stack slug for service account tokens.",
			},
			"allowed_stacks": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Cloud mode only. Stack slugs callers may choose for service account tokens. Include the default stack if set.",
			},
			"access_policy": {
				Type:        framework.TypeString,
				Description: "Name of an existing access policy to issue tokens for.",
			},
			"scopes": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Create an access policy with these scopes for each lease, such as metrics:write,logs:write.",
			},
			"realms": {
				Type:        framework.TypeSlice,
				Description: realmDescription,
			},
			"allowed_subnets": {
				Type:        framework.TypeCommaStringSlice,
				Description: "Networks, in CIDR form, that may use the created access policy.",
			},
			"region": {
				Type:        framework.TypeString,
				Description: "Region of the access policy. Defaults to the region in config.",
			},
			"ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Lease length. Default one hour.",
			},
			"max_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Longest total life, renewals included. Default the same as ttl. The token's expiry in Grafana follows it.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: knownFieldsOnly(b.roleRead)},
			logical.UpdateOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.roleWrite), ForwardPerformanceStandby: true},
			logical.DeleteOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.roleDelete), ForwardPerformanceStandby: true},
		},
		HelpSynopsis:    "Define which credential a role issues.",
		HelpDescription: "Name an existing identity, or give the permissions for one that is created for each lease and deleted with it. A write replaces the whole role.",
	}
}

func (b *backend) pathRoleList() *framework.Path {
	return &framework.Path{
		Pattern: rolePrefix + "?$",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{Callback: b.roleList},
		},
		HelpSynopsis: "List the roles.",
	}
}

func (b *backend) roleList(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	names, err := req.Storage.List(ctx, rolePrefix)
	if err != nil {
		return nil, err
	}

	return logical.ListResponse(names), nil
}

func (b *backend) roleDelete(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	return nil, req.Storage.Delete(ctx, rolePrefix+d.Get("name").(string))
}

func (b *backend) roleRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	r, err := getRole(ctx, req.Storage, d.Get("name").(string))
	if err != nil || r == nil {
		return nil, err
	}

	data := map[string]any{
		"credential_type": r.Type,
		"ttl":             r.TTL,
		"max_ttl":         r.MaxTTL,
	}

	for name, value := range map[string]string{
		"service_account": r.ServiceAccount,
		"basic_role":      r.BasicRole,
		"stack":           r.Stack,
		"access_policy":   r.AccessPolicy,
		"region":          r.Region,
	} {
		if value != "" {
			data[name] = value
		}
	}

	if len(r.RBACRoles) > 0 {
		data["rbac_roles"] = r.RBACRoles
	}

	if len(r.Teams) > 0 {
		data["teams"] = r.Teams
	}

	if len(r.AllowedStacks) > 0 {
		data["allowed_stacks"] = r.AllowedStacks
	}

	if len(r.Scopes) > 0 {
		data["scopes"] = r.Scopes
		data["realms"] = r.realmData()
	}

	if len(r.AllowedSubnets) > 0 {
		data["allowed_subnets"] = r.AllowedSubnets
	}

	return &logical.Response{Data: data}, nil
}

// realmData turns the realms into plain maps, which is what the plugin protocol
// can carry.
func (r *role) realmData() []any {
	encoded, _ := json.Marshal(r.Realms) // strings only, cannot fail

	var data []any

	_ = json.Unmarshal(encoded, &data)

	return data
}

func (b *backend) roleWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	r, err := parseRole(d)
	if err != nil {
		return nil, err
	}

	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	if cfg == nil {
		return nil, errNoConfig()
	}

	if _, err := r.target(cfg); err != nil {
		return nil, err
	}

	if err := putJSON(ctx, req.Storage, rolePrefix+d.Get("name").(string), r); err != nil {
		return nil, err
	}

	return withWarnings(nil, r.warnings(int64(b.System().MaxLeaseTTL()/time.Second))), nil
}

func errNoConfig() error {
	return badRequest("the mount has no config yet; write config first")
}

func (r *role) warnings(mountMax int64) []string {
	var warnings []string

	for _, scope := range r.Scopes {
		if slices.Contains(escapeScopes, scope) {
			warnings = append(warnings, "a token with "+scope+" can create credentials that outlive its lease")
		}
	}

	if r.BasicRole == "Admin" {
		warnings = append(warnings, "a service account with the Admin role can create credentials that outlive its lease")
	}

	if r.MaxTTL > mountMax {
		warnings = append(warnings, "max_ttl is longer than the mount allows, so the mount's limit applies")
	}

	return warnings
}

func parseRole(d *framework.FieldData) (*role, error) {
	r := &role{
		Type:           d.Get("credential_type").(string),
		ServiceAccount: d.Get("service_account").(string),
		BasicRole:      d.Get("basic_role").(string),
		RBACRoles:      unique(d.Get("rbac_roles").([]string)),
		Teams:          unique(d.Get("teams").([]string)),
		Stack:          d.Get("stack").(string),
		AllowedStacks:  unique(d.Get("allowed_stacks").([]string)),
		AccessPolicy:   d.Get("access_policy").(string),
		Scopes:         d.Get("scopes").([]string),
		AllowedSubnets: d.Get("allowed_subnets").([]string),
		Region:         d.Get("region").(string),
	}

	var err error

	switch r.Type {
	case typeServiceAccount:
		if wrong := sentFields(d, policyFields...); len(wrong) > 0 {
			return nil, badRequest("%s: only for credential_type=%s", strings.Join(wrong, ", "), typeAccessPolicy)
		}

		err = r.checkAccount()
	case typeAccessPolicy:
		if wrong := sentFields(d, accountFields...); len(wrong) > 0 {
			return nil, badRequest("%s: only for credential_type=%s", strings.Join(wrong, ", "), typeServiceAccount)
		}

		if r.Realms, err = parseRealms(d.Get("realms").([]any)); err == nil {
			err = r.checkPolicy()
		}
	default:
		err = badRequest("credential_type must be %q or %q", typeServiceAccount, typeAccessPolicy)
	}

	if err != nil {
		return nil, err
	}

	r.TTL, r.MaxTTL, err = roleTTLs(int64(d.Get("ttl").(int)), int64(d.Get("max_ttl").(int)))
	if err != nil {
		return nil, err
	}

	return r, nil
}

func (r *role) checkAccount() error {
	switch {
	case (r.ServiceAccount == "") == (r.BasicRole == ""):
		return badRequest("give exactly one of service_account (use an existing one) and basic_role (create one for each lease)")
	case r.BasicRole != "" && !slices.Contains(basicRoles, r.BasicRole):
		return badRequest("basic_role must be one of %s", strings.Join(basicRoles, ", "))
	case r.Stack != "" && !slugPattern.MatchString(r.Stack):
		return badRequest("stack must be the stack's slug, such as example")
	case r.Stack != "" && len(r.AllowedStacks) > 0 && !slices.Contains(r.AllowedStacks, r.Stack):
		return badRequest("the default stack must be in allowed_stacks")
	case r.BasicRole == "" && len(r.RBACRoles)+len(r.Teams) > 0:
		return badRequest("rbac_roles and teams need basic_role: the engine never changes an existing service account")
	case len(r.RBACRoles) > maxRBACRoles:
		return badRequest("rbac_roles: at most %d", maxRBACRoles)
	case len(r.Teams) > maxTeams:
		return badRequest("teams: at most %d", maxTeams)
	}

	for _, stack := range r.AllowedStacks {
		if !slugPattern.MatchString(stack) {
			return badRequest("allowed_stacks must contain only stack slugs, such as example")
		}
	}

	return nil
}

// unique drops repeated names and keeps the order.
func unique(names []string) []string {
	var kept []string

	for _, name := range names {
		if !slices.Contains(kept, name) {
			kept = append(kept, name)
		}
	}

	return kept
}

func (r *role) checkPolicy() error {
	creates := len(r.Scopes) > 0 || len(r.Realms) > 0 || len(r.AllowedSubnets) > 0

	switch {
	case (r.AccessPolicy == "") == !creates:
		return badRequest("give either access_policy (use an existing one) or scopes and realms (create one for each lease)")
	case creates && (len(r.Scopes) == 0 || len(r.Realms) == 0):
		return badRequest("creating an access policy needs both scopes and realms")
	case r.Region != "" && !slugPattern.MatchString(r.Region):
		return badRequest("region must look like prod-eu-west-2")
	}

	for _, subnet := range r.AllowedSubnets {
		if _, err := netip.ParsePrefix(subnet); err != nil {
			return badRequest("allowed_subnets: %q is not a network such as 192.0.2.0/24", subnet)
		}
	}

	return nil
}

// parseRealms takes a JSON list, or a string that holds one, which is all the
// command line can send.
func parseRealms(raw []any) ([]realm, error) {
	if len(raw) == 0 {
		return nil, nil
	}

	var encoded []byte

	if text, ok := raw[0].(string); ok && len(raw) == 1 {
		encoded = []byte(text)
	} else {
		var err error
		if encoded, err = json.Marshal(raw); err != nil {
			return nil, badRequest("realms: %s", err)
		}
	}

	var realms []realm

	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&realms); err != nil {
		return nil, badRequest(`realms must be a JSON list such as [{"type":"stack","identifier":"123456"}]: %s`, err)
	}

	if decoder.More() {
		return nil, badRequest("realms holds more than one JSON list")
	}

	for _, item := range realms {
		if !slices.Contains(realmTypes, item.Type) {
			return nil, badRequest("realms: type must be org or stack")
		}

		if digitsOnly.MatchString(item.Identifier) {
			continue
		}

		if item.Type == "org" {
			return nil, badRequest("realms: identifier of an org must be its numeric ID, as a string")
		}

		if !slugPattern.MatchString(item.Identifier) {
			return nil, badRequest("realms: identifier of a stack must be its slug, such as example, or its numeric ID, as a string")
		}
	}

	return realms, nil
}

func roleTTLs(ttl, maxTTL int64) (int64, int64, error) {
	standard := int64(defaultTTL / time.Second)

	switch {
	case ttl < 0 || maxTTL < 0:
		return 0, 0, badRequest("ttl and max_ttl must not be negative")
	case ttl == 0 && maxTTL == 0:
		return standard, standard, nil
	case ttl == 0:
		return min(standard, maxTTL), maxTTL, nil
	case maxTTL == 0:
		return ttl, ttl, nil
	case ttl > maxTTL:
		return 0, 0, badRequest("ttl must not be longer than max_ttl")
	}

	return ttl, maxTTL, nil
}
