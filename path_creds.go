package grafanasecrets

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	issueTimeout = time.Minute
	// undoTimeout is for cleaning up after a failed issue. It has its own time,
	// because the request's may have run out.
	undoTimeout = 30 * time.Second
	// expiryMargin keeps a lease renewed to its limit from outlasting its token.
	expiryMargin = time.Minute
	// cleanupMargin is how long after a token expires the periodic task looks
	// for what it left.
	cleanupMargin = 5 * time.Minute

	// Caller attribution shares the existing role budget, so the whole
	// name (including prefix and random suffix) is still at most 82 bytes.
	maxNameStem = 64
	maxCaller   = 32
)

func (b *backend) pathCreds() *framework.Path {
	path := credsPath("creds/", b.credsRead, "Issue a credential for a role.")
	path.Operations[logical.UpdateOperation] = path.Operations[logical.ReadOperation]

	return path
}

// pathCredsKV is where a client that only knows KV version 2 looks for
// creds/<name>: it puts data/ in front of the path.
func (b *backend) pathCredsKV() *framework.Path {
	return credsPath("data/creds/", b.credsReadKV, "Issue a credential for a role, in the shape of a KV version 2 secret.")
}

func credsPath(prefix string, read framework.OperationFunc, synopsis string) *framework.Path {
	return &framework.Path{
		Pattern: prefix + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {Type: framework.TypeString, Description: "Name of the role."},
			"stack": {
				Type:        framework.TypeString,
				Description: "Choose a stack from the role's allowed_stacks. Required if the role has no default stack in cloud mode for service account tokens.",
			},
			"ttl": {
				Type:        framework.TypeDurationSecond,
				Description: "Make the credential last this long at most, renewals included. No longer than max_ttl of the role.",
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: knownFieldsOnly(read), ForwardPerformanceStandby: true},
		},
		HelpSynopsis: synopsis,
	}
}

// credsReadKV is credsRead with the answer nested as KV version 2 does it. The
// lease stays on the response, so a client that renews leases still can.
func (b *backend) credsReadKV(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	resp, err := b.credsRead(ctx, req, d)
	if err != nil {
		return nil, err
	}

	now := b.now().UTC()
	resp.Data = map[string]any{
		"data": resp.Data,
		"metadata": map[string]any{
			"created_time":    now.Format(time.RFC3339Nano),
			"custom_metadata": nil,
			"deletion_time":   "",
			"destroyed":       false,
			// Every read is a new credential, so the version has to change.
			"version": now.Unix(),
		},
	}

	return resp, nil
}

// issued is a new credential and the identity it belongs to.
type issued struct {
	identityID string
	token      *object
	value      string
}

func (b *backend) credsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()

	name := d.Get("name").(string)

	cfg, err := getConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}

	if cfg == nil {
		return nil, errNoConfig()
	}

	r, err := getRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}

	if r == nil {
		return nil, badRequest("unknown role %q", name)
	}

	if len(sentFields(d, "ttl")) > 0 {
		asked, longest := int64(d.Get("ttl").(int)), r.MaxTTL
		if asked < 1 || asked > longest {
			return nil, badRequest("ttl must be between one second and max_ttl of the role, which is %s", time.Duration(longest)*time.Second)
		}

		r.TTL, r.MaxTTL = asked, asked
	}

	t, err := r.target(cfg)
	if err != nil {
		return nil, err
	}

	stackChoices := func() string {
		return strings.Join(slices.Sorted(slices.Values(r.AllowedStacks)), ", ")
	}

	if len(sentFields(d, "stack")) > 0 {
		if len(r.AllowedStacks) == 0 {
			return nil, badRequest("this role does not accept a stack parameter")
		}

		stack := d.Get("stack").(string)
		if !slices.Contains(r.AllowedStacks, stack) {
			return nil, badRequest("stack must be in the role's allowed_stacks: %s", stackChoices())
		}

		t.Stack = stack
	} else if len(r.AllowedStacks) > 0 && t.Stack == "" {
		return nil, badRequest("stack is required; choose one of the role's allowed_stacks: %s", stackChoices())
	}

	stem := name
	if cfg.IncludeCallerInName && req.DisplayName != "" {
		caller := namePart(req.DisplayName, maxCaller)
		stem = namePart(name, maxNameStem-len(caller)-1) + "-" + caller
	}

	resp, err := b.issue(ctx, req.Storage, cfg, r, t, stem)
	b.metrics.issue.WithLabelValues(r.Type, outcome(err)).Inc()
	b.health.noticed(err)

	return resp, codedError(err)
}

func (b *backend) issue(ctx context.Context, s logical.Storage, cfg *config, r *role, t target, stem string) (*logical.Response, error) {
	c, err := b.newClient(cfg)
	if err != nil {
		return nil, err
	}

	rec := &cleanupRecord{Name: newName(stem), URL: cfg.URL, target: t}

	var stack *cloudStack
	if existing := r.attached(); existing != "" {
		identity, err := c.findIdentity(ctx, t, existing)
		if err != nil {
			return nil, err
		}

		if identity == nil {
			return nil, badRequest("Grafana has no service account or access policy named %q", existing)
		}

		if identity.Disabled {
			return nil, badRequest("%q is disabled in Grafana, so its tokens would not work; enable it there first", existing)
		}

		rec.IdentityID = identity.ID
		r.Realms = identity.Realms
	} else if len(r.Realms) > 0 {
		resolved, stacks, err := c.resolveRealms(ctx, r.Realms)
		if err != nil {
			return nil, err
		}

		r.Realms = resolved
		stack = stacks[onlyStack(resolved)]
	}

	g, err := b.prepareGrants(ctx, s, cfg, c, r, t)
	if err != nil {
		return nil, err
	}

	if g != nil {
		defer g.release()
		stack = g.stack
	}

	where, err := c.whereToUse(ctx, cfg, t, stack, r.Realms)
	if err != nil {
		return nil, err
	}

	mountMax := b.System().MaxLeaseTTL()
	maxTTL := min(time.Duration(r.MaxTTL)*time.Second, mountMax)
	ttl := min(time.Duration(r.TTL)*time.Second, maxTTL)
	lifetime := maxTTL + expiryMargin

	now := b.now()
	expires := now.Add(lifetime)
	rec.Due = expires.Add(cleanupMargin).Unix()
	rec.TokenExpiresAt = expires.Unix()

	// Stored before anything exists in Grafana, so that nothing can be left
	// there without a record of it.
	key := rec.key()
	if err := putJSON(ctx, s, key, rec); err != nil {
		return nil, err
	}

	cred, err := b.create(ctx, c, r, rec, g, lifetime, now)
	if err == nil {
		err = g.settle(ctx, b.teamWait)
	}

	if err != nil {
		b.undo(ctx, s, cfg, key, rec, refused(err))

		return nil, err
	}

	data := map[string]any{
		"token":           cred.value,
		"token_id":        cred.token.ID,
		"token_name":      rec.Name,
		"identity_id":     cred.identityID,
		"credential_type": r.Type,
		"expires_at":      expires.UTC().Format(time.RFC3339),
	}

	maps.Copy(data, where)

	if t.Stack != "" {
		data["stack"] = t.Stack
	}

	if t.Region != "" {
		data["region"] = t.Region
	}

	resp := b.Secret(secretTokenType).Response(data, map[string]any{
		"cleanup_key":     key,
		"ttl_seconds":     int64(ttl / time.Second),
		"max_ttl_seconds": int64(maxTTL / time.Second),
	})
	resp.Secret.TTL = ttl
	resp.Secret.MaxTTL = maxTTL

	b.Logger().Debug("issued a credential", "token_name", rec.Name, "token_id", cred.token.ID)

	return resp, nil
}

func (b *backend) create(ctx context.Context, c *client, r *role, rec *cleanupRecord, g *grants, lifetime time.Duration, now time.Time) (*issued, error) {
	cred := &issued{identityID: rec.IdentityID}

	if cred.identityID == "" {
		var (
			identity *object
			err      error
		)

		if r.Type == typeAccessPolicy {
			identity, err = c.createPolicy(ctx, rec.Region, rec.Name,
				policySpec{Scopes: r.Scopes, Realms: r.Realms, AllowedSubnets: r.AllowedSubnets})
		} else {
			identity, err = c.createAccount(ctx, rec.Stack, rec.Name, r.BasicRole)
		}

		if err != nil {
			rec.nothing = refused(err)

			return nil, err
		}

		cred.identityID = identity.ID
	}

	// Before the token, so that nobody gets one with only half of its rights.
	if g != nil {
		if err := g.assign(ctx, cred.identityID); err != nil {
			return nil, err
		}

		g.release()
	}

	makeToken := func() (err error) {
		cred.token, cred.value, err = c.createToken(ctx, rec.target, cred.identityID, rec.Name, lifetime, now)

		return err
	}

	var err error
	if r.Type == typeServiceAccount && rec.IdentityID == "" {
		// Grafana can briefly answer 400 for an account it has just created.
		err = c.retryOn(ctx, http.StatusBadRequest, makeToken)
	} else {
		err = makeToken()
	}

	// Without an identity of its own, the token was the only thing to create.
	rec.nothing = rec.IdentityID != "" && refused(err)

	if statusOf(err) == http.StatusBadRequest {
		return nil, fmt.Errorf("%w; if Grafana limits token lifetimes, lower max_ttl", err)
	}

	if err != nil {
		return nil, err
	}

	return cred, nil
}

// undo removes whatever the record names, after a failure or when a helper has
// done its work. If settled is false, Grafana may still finish a call that
// creates it, so the record stays for the periodic task.
func (b *backend) undo(ctx context.Context, s logical.Storage, cfg *config, key string, rec *cleanupRecord, settled bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), undoTimeout)
	defer cancel()

	var cleanErr error
	if !rec.nothing {
		cleanErr = b.cleanUp(ctx, cfg, rec)
	}

	if cleanErr != nil {
		b.Logger().Warn("could not clean up; will try again", "name", rec.Name, "error", cleanErr)

		if err := b.queueNow(ctx, s, key, rec); err != nil {
			b.Logger().Warn("could not queue the cleanup; it stays for later", "name", rec.Name, "error", err)
		}

		b.attempts.failed(rec.Name, cleanErr, b.now())

		return
	}

	if !settled {
		return
	}

	if err := forget(ctx, s, key, rec); err != nil {
		b.Logger().Warn("could not delete a cleanup record; it does no harm", "name", rec.Name, "error", err)
	}
}

// newName makes a unique name from the characters that access policies allow.
func newName(stem string) string {
	return "obao-" + namePart(stem, maxNameStem) + "-" + randomPart()
}

func namePart(value string, limit int) string {
	clean := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}

		return '-'
	}, strings.ToLower(value))

	return clean[:min(len(clean), limit)]
}

func randomPart() string {
	random := make([]byte, 8)
	_, _ = rand.Read(random) // never fails

	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(random))[:12]
}
