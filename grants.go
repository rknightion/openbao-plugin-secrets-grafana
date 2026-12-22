package grafanasecrets

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	maxRBACRoles = 20
	maxTeams     = 10

	// teamWait is how long Grafana can take to apply a new team membership,
	// with a margin. We measured 5.3 seconds at most.
	teamWait = 6 * time.Second

	// helperPrefix cannot start the name of a lease's account, which starts
	// with obao-.
	helperPrefix = "obao_helper-"
	helperLife   = 10 * time.Minute
)

// grants is what a role gives to the accounts it creates, besides a basic role.
// Its client talks to the Grafana itself, not through the Cloud API.
type grants struct {
	client   *client
	roleUIDs []string
	teamIDs  []string
	joined   time.Time
	// release deletes the helper, if there is one. It may be called twice.
	release func()
}

// prepareGrants finds the RBAC roles and teams of r. It returns nil if r has
// none. The caller must call release.
func (b *backend) prepareGrants(ctx context.Context, s logical.Storage, cfg *config, c *client, r *role, t target) (*grants, error) {
	if len(r.RBACRoles) == 0 && len(r.Teams) == 0 {
		return nil, nil
	}

	g := &grants{client: c, release: func() {}}
	if t.Stack == "" {
		return g, g.lookUp(ctx, r)
	}

	if err := b.addHelper(ctx, s, cfg, c, t, g); err != nil {
		return nil, err
	}

	// The stack can take a moment to accept the helper's token.
	err := c.retryOn(ctx, http.StatusUnauthorized, func() error { return g.lookUp(ctx, r) })
	if err != nil {
		g.release()

		return nil, err
	}

	return g, nil
}

// addHelper makes an Admin account on a stack for the calls that the Cloud API
// does not pass on. It lives until the grants are assigned.
func (b *backend) addHelper(ctx context.Context, s logical.Storage, cfg *config, c *client, t target, g *grants) error {
	address, err := c.stackURL(ctx, t.Stack)
	if err != nil {
		return err
	}

	now := b.now()
	expires := now.Add(helperLife).Unix()
	rec := &cleanupRecord{Name: helperPrefix + randomPart(), Due: expires, TokenExpiresAt: expires, URL: cfg.URL, target: t}

	key := rec.key()
	if err := putJSON(ctx, s, key, rec); err != nil {
		return err
	}

	token, err := c.createHelper(ctx, t, rec.Name, now)
	if err != nil {
		b.undo(ctx, s, cfg, key, rec, refused(err))

		return err
	}

	removed := false
	g.release = func() {
		if !removed {
			removed = true
			b.undo(ctx, s, cfg, key, rec, true)
		}
	}

	atStack := *cfg
	atStack.URL, atStack.Token = address, token

	g.client, err = b.newClient(&atStack)
	if err != nil {
		g.release()
	}

	return err
}

func (c *client) createHelper(ctx context.Context, t target, name string, now time.Time) (string, error) {
	account, err := c.createAccount(ctx, t.Stack, name, "Admin")
	if err != nil {
		return "", err
	}

	var value string

	err = c.retryOn(ctx, http.StatusBadRequest, func() (err error) {
		_, value, err = c.createToken(ctx, t, account.ID, name, helperLife, now)

		return err
	})

	return value, err
}

func (g *grants) lookUp(ctx context.Context, r *role) error {
	g.roleUIDs, g.teamIDs = nil, nil

	if len(r.RBACRoles) > 0 {
		known, err := g.client.rbacRoles(ctx)
		if statusOf(err) == http.StatusNotFound {
			return badRequest("rbac_roles: this Grafana has no RBAC roles; they need Grafana Enterprise or Grafana Cloud")
		}

		if err != nil {
			return err
		}

		for _, name := range r.RBACRoles {
			found := byName(known, name)
			if found == nil {
				return badRequest("rbac_roles: %q does not exist, or the parent lacks permission to see or grant it", name)
			}

			g.roleUIDs = append(g.roleUIDs, found.ID)
		}
	}

	for _, name := range r.Teams {
		found, err := g.client.findTeam(ctx, name)
		if err != nil {
			return err
		}

		if found == nil {
			return badRequest("teams: %q does not exist, or the parent lacks permission to see or grant it", name)
		}

		g.teamIDs = append(g.teamIDs, found.ID)
	}

	return nil
}

func (g *grants) assign(ctx context.Context, accountID string) error {
	if len(g.roleUIDs) > 0 {
		if err := g.client.setRBACRoles(ctx, accountID, g.roleUIDs); err != nil {
			return err
		}
	}

	for _, id := range g.teamIDs {
		if err := g.client.joinTeam(ctx, id, accountID); err != nil {
			return err
		}
	}

	g.joined = time.Now()

	return nil
}

// settle waits until Grafana applies the team memberships.
func (g *grants) settle(ctx context.Context, wait time.Duration) error {
	if g == nil || len(g.teamIDs) == 0 {
		return nil
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Until(g.joined.Add(wait))):
		return nil
	}
}

// stackURL returns the address of a stack's own Grafana.
func (c *client) stackURL(ctx context.Context, stack string) (string, error) {
	const operation = "find_stack"

	var out struct {
		URL string `json:"url"`
	}

	err := c.do(ctx, operation, http.MethodGet, "/instances/"+url.PathEscape(stack), nil, nil, &out)

	// The Cloud API answers 409 for a stack that it does not know.
	if status := statusOf(err); status == http.StatusConflict || status == http.StatusNotFound {
		return "", badRequest("stack: Grafana Cloud has no stack %q", stack)
	}

	if err != nil {
		return "", err
	}

	if !strings.HasPrefix(out.URL, "https://") {
		return "", &apiError{Operation: operation, Message: "the address of the stack is not https"}
	}

	return strings.TrimRight(out.URL, "/"), nil
}

func (c *client) rbacRoles(ctx context.Context) ([]object, error) {
	var out []struct {
		UID  string `json:"uid"`
		Name string `json:"name"`
	}

	err := c.do(ctx, "find_rbac_roles", http.MethodGet, "/api/access-control/roles", url.Values{"delegatable": {"true"}}, nil, &out)
	if err != nil {
		return nil, err
	}

	roles := make([]object, 0, len(out))
	for _, role := range out {
		roles = append(roles, object{ID: role.UID, Name: role.Name})
	}

	return roles, nil
}

func (c *client) findTeam(ctx context.Context, name string) (*object, error) {
	var out struct {
		Teams []numbered `json:"teams"`
	}

	if err := c.do(ctx, "find_team", http.MethodGet, "/api/teams/search", url.Values{"name": {name}}, nil, &out); err != nil {
		return nil, err
	}

	i := slices.IndexFunc(out.Teams, func(team numbered) bool { return team.Name == name })
	if i < 0 {
		return nil, nil
	}

	return out.Teams[i].object(), nil
}

func (c *client) setRBACRoles(ctx context.Context, accountID string, uids []string) error {
	path := "/api/access-control/users/" + url.PathEscape(accountID) + "/roles"

	return c.do(ctx, "set_rbac_roles", http.MethodPut, path, nil, map[string]any{"roleUids": uids}, nil)
}

func (c *client) joinTeam(ctx context.Context, teamID, accountID string) error {
	id, err := strconv.ParseInt(accountID, 10, 64)
	if err != nil {
		return err
	}

	path := "/api/teams/" + url.PathEscape(teamID) + "/members"

	return c.do(ctx, "join_team", http.MethodPost, path, nil, map[string]any{"userId": id}, nil)
}
