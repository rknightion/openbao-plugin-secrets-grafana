package grafanasecrets

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	configKey = "config"

	modeGrafana = "grafana"
	modeCloud   = "cloud"

	defaultCloudURL = "https://grafana.com/api"

	tls12 = "1.2"
	tls13 = "1.3"

	shortestRotation = 3600
)

// slugPattern fits stack and region slugs, which go into URLs.
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

type config struct {
	Mode            string    `json:"mode"`
	URL             string    `json:"url"`
	Token           string    `json:"token"`
	Region          string    `json:"region,omitempty"`
	CACert          string    `json:"ca_cert,omitempty"`
	TLSMinVersion   string    `json:"tls_min_version"`
	ParentIdentity  string    `json:"parent_identity,omitempty"`
	ParentTokenName string    `json:"parent_token_name,omitempty"`
	Retiring        *retiring `json:"retiring,omitempty"`

	IncludeCallerInName bool `json:"include_caller_in_name,omitempty"`

	// All in seconds. The last two are Unix times, and 0 means none.
	RotationPeriod     int64 `json:"rotation_period,omitempty"`
	ParentTTL          int64 `json:"parent_ttl,omitempty"`
	RotationClockStart int64 `json:"rotation_clock_start,omitempty"`
	ParentExpiresAt    int64 `json:"parent_expires_at,omitempty"`
	// ExpiryChecked tells an expiry of 0 from one that nobody has looked up.
	ExpiryChecked bool `json:"expiry_checked,omitempty"`
}

// retiring is a parent token that rotation replaced and still has to delete.
type retiring struct {
	TokenName  string `json:"token_name"`
	IdentityID string `json:"identity_id"`
	Region     string `json:"region,omitempty"`
	// DeleteAfter gives requests that already read the old token time to end.
	DeleteAfter int64 `json:"delete_after,omitempty"`
}

// parentTarget says where the parent token itself lives.
func (c *config) parentTarget() target {
	if c.Mode == modeCloud {
		return target{Type: typeAccessPolicy, Region: c.Region}
	}

	return target{Type: typeServiceAccount}
}

func getConfig(ctx context.Context, s logical.Storage) (*config, error) {
	return getJSON[config](ctx, s, configKey)
}

func getJSON[T any](ctx context.Context, s logical.Storage, key string) (*T, error) {
	entry, err := s.Get(ctx, key)
	if err != nil || entry == nil {
		return nil, err
	}

	out := new(T)
	if err := entry.DecodeJSON(out); err != nil {
		return nil, err
	}

	return out, nil
}

func putJSON(ctx context.Context, s logical.Storage, key string, value any) error {
	entry, err := logical.StorageEntryJSON(key, value)
	if err != nil {
		return err
	}

	// Returned as it is: OpenBao forwards the request to the active node when
	// it sees logical.ErrReadOnly.
	return s.Put(ctx, entry)
}

func (b *backend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern: "config",
		Fields: map[string]*framework.FieldSchema{
			"mode": {
				Type:          framework.TypeString,
				AllowedValues: []any{modeGrafana, modeCloud},
				Description:   `"grafana" (default) for one Grafana organisation, or "cloud" for a Grafana Cloud organisation. Fixed once set.`,
			},
			"url": {
				Type:        framework.TypeString,
				Description: "Address of Grafana. Required in grafana mode. Defaults to " + defaultCloudURL + " in cloud mode. Changing it needs token in the same write.",
			},
			"token": {
				Type:         framework.TypeString,
				DisplayAttrs: &framework.DisplayAttributes{Sensitive: true},
				Description:  "Parent credential: a service account token in grafana mode, an access policy token in cloud mode. Never returned.",
			},
			"region": {
				Type:        framework.TypeString,
				Description: "Cloud mode only. Default region for access policies, such as prod-eu-west-2.",
			},
			"ca_cert": {
				Type:        framework.TypeString,
				Description: "PEM certificates to trust instead of the system's, for a private CA.",
			},
			"tls_min_version": {
				Type:          framework.TypeString,
				AllowedValues: []any{tls13, tls12},
				Description:   "Oldest TLS version to accept: 1.3 (default), or 1.2 for a Grafana that cannot use 1.3.",
			},
			"parent_identity": {
				Type:        framework.TypeString,
				Description: "Name of the service account or access policy that the parent token belongs to. Needed for config/rotate-root.",
			},
			"parent_token_name": {
				Type:        framework.TypeString,
				Description: "Name of the parent token itself. Needed for config/rotate-root, which deletes that token.",
			},
			"rotation_period": {
				Type:        framework.TypeDurationSecond,
				Description: "Replace the parent token when it has been in use this long. 0 (default) turns this off. At least one hour. Needs parent_identity and parent_token_name.",
			},
			"parent_ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Expiry of parent tokens that the engine creates. 0 (default) means none. At least one hour, and at least twice rotation_period. For a Grafana that limits token lifetimes.",
			},
			"include_caller_in_name": {
				Type:        framework.TypeBool,
				Description: "Include part of the caller's OpenBao display name in names created for leases. Off by default.",
			},
			"verify_connection": {
				Type:        framework.TypeBool,
				Default:     true,
				Description: "Try the credential, and look up parent_token_name, before storing them.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation:   &framework.PathOperation{Callback: knownFieldsOnly(b.configRead)},
			logical.UpdateOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.configWrite), ForwardPerformanceStandby: true},
			logical.DeleteOperation: &framework.PathOperation{Callback: knownFieldsOnly(b.configDelete), ForwardPerformanceStandby: true},
		},
		HelpSynopsis:    "Set the Grafana to talk to and the parent credential.",
		HelpDescription: "A write changes only the fields it names.",
	}
}

func (b *backend) configRead(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := getConfig(ctx, req.Storage)
	if err != nil || cfg == nil {
		return nil, err
	}

	data := map[string]any{
		"mode":                   cfg.Mode,
		"url":                    cfg.URL,
		"token_set":              cfg.Token != "",
		"ca_cert":                cfg.CACert,
		"tls_min_version":        cfg.TLSMinVersion,
		"parent_identity":        cfg.ParentIdentity,
		"parent_token_name":      cfg.ParentTokenName,
		"rotation_period":        cfg.RotationPeriod,
		"parent_ttl":             cfg.ParentTTL,
		"include_caller_in_name": cfg.IncludeCallerInName,
	}

	for name, at := range map[string]int64{
		"rotation_clock_start": cfg.RotationClockStart,
		"parent_expires_at":    cfg.ParentExpiresAt,
	} {
		if at != 0 {
			data[name] = timestamp(at)
		}
	}

	if cfg.Mode == modeCloud {
		data["region"] = cfg.Region
	}

	if cfg.Retiring != nil {
		data["retiring_token_name"] = cfg.Retiring.TokenName
	}

	return &logical.Response{Data: data}, nil
}

func (b *backend) configDelete(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	b.configMu.Lock()
	defer b.configMu.Unlock()

	return nil, req.Storage.Delete(ctx, configKey)
}

func (b *backend) configWrite(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.configMu.Lock()
	defer b.configMu.Unlock()

	old, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	cfg, warnings, err := mergeConfig(old, d, b.now())
	if err != nil {
		return nil, err
	}

	if d.Get("verify_connection").(bool) {
		warning, err := b.verify(ctx, cfg)
		if err != nil {
			return nil, err
		}

		if warning != "" {
			warnings = append(warnings, warning)
		}

		if cfg.namesParent() {
			err := b.checkParentToken(ctx, cfg)

			switch {
			case isBadRequest(err):
				return nil, err
			case err != nil:
				warnings = append(warnings, "parent_identity and parent_token_name were not checked: "+err.Error())
			}
		}
	}

	if err := putJSON(ctx, req.Storage, configKey, cfg); err != nil {
		return nil, err
	}

	b.rotateAfter = time.Time{}
	b.health.checkSoon()

	if _, sent := d.GetOk("token"); sent || cfg.rotatesUnlike(old) {
		warnings = append(warnings, cfg.rotationWarnings()...)
	}

	return withWarnings(nil, warnings), nil
}

func withWarnings(resp *logical.Response, warnings []string) *logical.Response {
	if len(warnings) == 0 {
		return resp
	}

	if resp == nil {
		resp = &logical.Response{}
	}

	for _, warning := range warnings {
		resp.AddWarning(warning)
	}

	return resp
}

func mergeConfig(old *config, d *framework.FieldData, now time.Time) (*config, []string, error) {
	var warnings []string

	cfg := &config{Mode: modeGrafana, TLSMinVersion: tls13}
	if old != nil {
		copied := *old
		cfg = &copied
	}

	if v, ok := d.GetOk("mode"); ok {
		mode := v.(string)

		switch {
		case mode != modeGrafana && mode != modeCloud:
			return nil, nil, badRequest("mode must be %q or %q", modeGrafana, modeCloud)
		case old != nil && mode != old.Mode:
			return nil, nil, badRequest("mode is already %q and cannot change; use another mount", old.Mode)
		}

		cfg.Mode = mode
	}

	if v, ok := d.GetOk("url"); ok {
		address, err := normaliseURL(v.(string))
		if err != nil {
			return nil, nil, err
		}

		cfg.URL = address
	}

	if cfg.URL == "" {
		if cfg.Mode == modeGrafana {
			return nil, nil, badRequest("url is required in %s mode", modeGrafana)
		}

		cfg.URL = defaultCloudURL
	}

	if strings.HasPrefix(cfg.URL, "http://") {
		warnings = append(warnings, "url uses plain http, so the parent credential and every issued token cross the network unencrypted")
	}

	_, newToken := d.GetOk("token")

	if v, ok := d.GetOk("token"); ok {
		cfg.Token = strings.TrimSpace(v.(string))
		cfg.ParentIdentity = ""
		cfg.ParentTokenName = ""
	} else if old != nil && cfg.URL != old.URL {
		// Otherwise anybody who can write config could have the stored
		// credential sent to an address of their own.
		return nil, nil, badRequest("changing url needs token in the same write")
	}

	if cfg.Token == "" {
		return nil, nil, badRequest("token is required")
	}

	if v, ok := d.GetOk("region"); ok {
		cfg.Region = v.(string)

		if cfg.Region != "" && cfg.Mode != modeCloud {
			return nil, nil, badRequest("region is only for %s mode", modeCloud)
		}

		if cfg.Region != "" && !slugPattern.MatchString(cfg.Region) {
			return nil, nil, badRequest("region must look like prod-eu-west-2")
		}
	}

	if v, ok := d.GetOk("ca_cert"); ok {
		cfg.CACert = v.(string)

		if cfg.CACert != "" {
			if _, err := caPool(cfg.CACert); err != nil {
				return nil, nil, badRequest("%s", err)
			}
		}
	}

	if v, ok := d.GetOk("tls_min_version"); ok {
		cfg.TLSMinVersion = v.(string)

		if cfg.TLSMinVersion != tls13 && cfg.TLSMinVersion != tls12 {
			return nil, nil, badRequest("tls_min_version must be %q or %q", tls13, tls12)
		}
	}

	if v, ok := d.GetOk("parent_identity"); ok {
		cfg.ParentIdentity = v.(string)
	}

	if v, ok := d.GetOk("parent_token_name"); ok {
		cfg.ParentTokenName = v.(string)

		if !newToken && cfg.Retiring != nil && cfg.ParentTokenName == cfg.Retiring.TokenName {
			return nil, nil, badRequest("parent_token_name: rotation has replaced %q with %q; leave parent_token_name out", cfg.ParentTokenName, old.ParentTokenName)
		}
	}

	if v, ok := d.GetOk("include_caller_in_name"); ok {
		cfg.IncludeCallerInName = v.(bool)
	}

	if err := cfg.mergeRotation(old, d, newToken, now); err != nil {
		return nil, nil, err
	}

	if old != nil && cfg.URL != old.URL {
		warnings = append(warnings, "url changed: credentials issued from "+old.URL+" are not deleted there until config points back at it, or they expire; revoke open leases before changing url")

		if cfg.Retiring != nil {
			warnings = append(warnings, "the old parent token "+cfg.Retiring.TokenName+" was not deleted from "+old.URL+"; delete it by hand")
			cfg.Retiring = nil
		}
	}

	if newToken && cfg.Retiring != nil {
		warnings = append(warnings, "parent token "+cfg.Retiring.TokenName+" is pending deletion; if you restored it, set parent_identity and parent_token_name in the same write as token")
	}

	return cfg, warnings, nil
}

// mergeRotation reads the schedule and decides whether its clock starts again.
func (c *config) mergeRotation(old *config, d *framework.FieldData, newToken bool, now time.Time) error {
	for name, field := range map[string]*int64{"rotation_period": &c.RotationPeriod, "parent_ttl": &c.ParentTTL} {
		if v, ok := d.GetOk(name); ok {
			*field = int64(v.(int))
		}

		if *field != 0 && *field < shortestRotation {
			return badRequest("%s must be 0 or at least one hour", name)
		}
	}

	if c.ParentTTL != 0 && c.ParentTTL < 2*c.RotationPeriod {
		return badRequest("parent_ttl must be at least twice rotation_period, to leave time to try again")
	}

	if c.RotationPeriod != 0 {
		if newToken && !c.namesParent() {
			return badRequest("writing token clears the previous parent names; scheduled rotation needs parent_identity and parent_token_name for the new token. " +
				"Include both in this write or set rotation_period=0 to turn the schedule off")
		}

		if err := readyToRotate(c); err != nil {
			return err
		}
	}

	newParent := newToken || old == nil || c.ParentIdentity != old.ParentIdentity || c.ParentTokenName != old.ParentTokenName
	if newParent {
		c.ParentExpiresAt = 0
		c.ExpiryChecked = false
	}

	if newParent || c.RotationPeriod != 0 && old.RotationPeriod == 0 {
		c.RotationClockStart = now.Unix()
	}

	return nil
}

func (c *config) namesParent() bool {
	return c.ParentIdentity != "" && c.ParentTokenName != ""
}

// rotatesUnlike reports whether a write changed what rotation will do.
func (c *config) rotatesUnlike(old *config) bool {
	return old == nil || c.ParentIdentity != old.ParentIdentity || c.ParentTokenName != old.ParentTokenName ||
		c.RotationPeriod != old.RotationPeriod || c.ParentTTL != old.ParentTTL
}

func (c *config) rotationWarnings() []string {
	if due, ok := c.rotationDue(); ok {
		return []string{"the token " + c.ParentTokenName + " of " + c.ParentIdentity + " will be replaced and deleted at " +
			timestamp(due.Unix()) + "; make sure that it is the token in this config, because the engine cannot tell"}
	}

	if c.ParentExpiresAt != 0 {
		return []string{"the parent token expires at " + timestamp(c.ParentExpiresAt) + " and nothing replaces it, because rotation_period is not set"}
	}

	if c.ParentTTL != 0 {
		return []string{"config/rotate-root will create a parent token that expires, and nothing replaces it then, because rotation_period is not set"}
	}

	return nil
}

func timestamp(unix int64) string {
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

func normaliseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", badRequest("url must be an http or https address")
	}

	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", badRequest("url must not hold a user, query or fragment")
	}

	u.Host = strings.ToLower(u.Host)

	return strings.TrimRight(u.String(), "/"), nil
}

// verify makes one read call with the parent credential.
func (b *backend) verify(ctx context.Context, cfg *config) (string, error) {
	note, err := b.probe(ctx, cfg)
	if err != nil {
		return "", badRequest("could not verify the connection (verify_connection=false skips this check): %s", err)
	}

	return note, nil
}
