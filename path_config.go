package grafanasecrets

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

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
}

// retiring is a parent token that rotation replaced and still has to delete.
type retiring struct {
	TokenName  string `json:"token_name"`
	IdentityID string `json:"identity_id"`
	Region     string `json:"region,omitempty"`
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
			"verify_connection": {
				Type:        framework.TypeBool,
				Default:     true,
				Description: "Try the credential before storing it.",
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
		"mode":              cfg.Mode,
		"url":               cfg.URL,
		"token_set":         cfg.Token != "",
		"ca_cert":           cfg.CACert,
		"tls_min_version":   cfg.TLSMinVersion,
		"parent_identity":   cfg.ParentIdentity,
		"parent_token_name": cfg.ParentTokenName,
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

	cfg, warnings, err := mergeConfig(old, d)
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
	}

	if err := putJSON(ctx, req.Storage, configKey, cfg); err != nil {
		return nil, err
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

func mergeConfig(old *config, d *framework.FieldData) (*config, []string, error) {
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
	}

	if old != nil && cfg.URL != old.URL {
		warnings = append(warnings, "url changed: credentials issued from "+old.URL+" are not deleted there until config points back at it, or they expire; revoke open leases before changing url")

		if cfg.Retiring != nil {
			warnings = append(warnings, "the old parent token "+cfg.Retiring.TokenName+" was not deleted from "+old.URL+"; delete it by hand")
			cfg.Retiring = nil
		}
	}

	return cfg, warnings, nil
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
	t := cfg.parentTarget()
	if cfg.Mode == modeCloud && cfg.Region == "" {
		return "the credential was not checked, because region is not set", nil
	}

	c, err := b.newClient(cfg)
	if err != nil {
		return "", err
	}

	_, err = c.findIdentity(ctx, t, "openbao-connection-check")

	switch {
	case err == nil:
		return "", nil
	case statusOf(err) == http.StatusForbidden && cfg.Mode == modeCloud:
		return "the credential works but cannot read access policies; it can only issue service account tokens", nil
	case statusOf(err) == http.StatusForbidden:
		return "the credential works but cannot read service accounts, so it cannot issue tokens", nil
	default:
		return "", badRequest("could not verify the connection (verify_connection=false skips this check): %s", err)
	}
}
