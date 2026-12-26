package grafanasecrets

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// cloudStack is what the Cloud API says about a stack.
type cloudStack struct {
	ID  int64  `json:"id"`
	URL string `json:"url"`

	PrometheusID  int64  `json:"hmInstancePromId"`
	PrometheusURL string `json:"hmInstancePromUrl"`
	LokiID        int64  `json:"hlInstanceId"`
	LokiURL       string `json:"hlInstanceUrl"`
	TempoID       int64  `json:"htInstanceId"`
	TempoURL      string `json:"htInstanceUrl"`
	PyroscopeID   int64  `json:"hpInstanceId"`
	PyroscopeURL  string `json:"hpInstanceUrl"`
	FleetID       int64  `json:"agentManagementInstanceId"`
	FleetURL      string `json:"agentManagementInstanceUrl"`
}

func stackPath(name string) string { return "/instances/" + url.PathEscape(name) }

// needStack looks up a stack by slug or numeric ID, and fails without it.
func (c *client) needStack(ctx context.Context, name string) (*cloudStack, error) {
	var out cloudStack

	err := c.do(ctx, "find_stack", http.MethodGet, stackPath(name), nil, nil, &out)

	switch status := statusOf(err); {
	case status == http.StatusConflict || status == http.StatusNotFound:
		// 409 is the Cloud API's answer for a stack that it does not know.
		return nil, badRequest("Grafana Cloud has no stack %q", name)
	case status == http.StatusForbidden:
		return nil, fmt.Errorf("%w; to look up stack %q, the parent needs stacks:read and a realm that covers it", err, name)
	case err != nil:
		return nil, err
	case out.ID == 0:
		return nil, &apiError{Operation: "find_stack", Message: "the response has no ID"}
	}

	return &out, nil
}

// wantStack is needStack for the addresses in a response. It returns nil if the
// parent may not see the stack, because issuing works without them.
func (c *client) wantStack(ctx context.Context, name string) (*cloudStack, error) {
	stack, err := c.needStack(ctx, name)
	if statusOf(err) == http.StatusForbidden || isBadRequest(err) {
		return nil, nil
	}

	return stack, err
}

// address is where the stack's own Grafana is.
func (s *cloudStack) address() (string, error) {
	if !strings.HasPrefix(s.URL, "https://") {
		return "", &apiError{Operation: "find_stack", Message: "the address of the stack is not https"}
	}

	return strings.TrimRight(s.URL, "/"), nil
}

// endpoints returns what a collector needs to use an access policy token on
// the stack: addresses, and the user names that go with them.
func (c *client) endpoints(ctx context.Context, stack *cloudStack) (map[string]any, error) {
	id := strconv.FormatInt(stack.ID, 10)

	var out struct {
		OTLP string `json:"otlpHttpUrl"`
	}

	if err := c.do(ctx, "find_stack_connections", http.MethodGet, stackPath(id)+"/connections", nil, nil, &out); err != nil {
		return nil, err
	}

	if out.OTLP != "" {
		out.OTLP = strings.TrimRight(out.OTLP, "/") + "/otlp"
	}

	data := map[string]any{"stack_id": id}

	for name, service := range map[string]struct {
		url      string
		username int64
	}{
		"otlp":             {out.OTLP, stack.ID},
		"prometheus":       {stack.PrometheusURL, stack.PrometheusID},
		"loki":             {stack.LokiURL, stack.LokiID},
		"tempo":            {stack.TempoURL, stack.TempoID},
		"pyroscope":        {stack.PyroscopeURL, stack.PyroscopeID},
		"fleet_management": {stack.FleetURL, stack.FleetID},
	} {
		if service.url != "" && service.username != 0 {
			data[name+"_url"] = service.url
			data[name+"_username"] = strconv.FormatInt(service.username, 10)
		}
	}

	return data, nil
}

// resolveRealms replaces stack slugs with IDs and returns the stacks it looked
// up, keyed by ID.
func (c *client) resolveRealms(ctx context.Context, realms []realm) ([]realm, map[string]*cloudStack, error) {
	resolved := make([]realm, 0, len(realms))
	ids := make(map[string]string)
	stacks := make(map[string]*cloudStack)

	for _, item := range realms {
		if slug := item.Identifier; !digitsOnly.MatchString(slug) {
			id, ok := ids[slug]
			if !ok {
				stack, err := c.needStack(ctx, slug)
				if err != nil {
					return nil, nil, err
				}

				id = strconv.FormatInt(stack.ID, 10)
				ids[slug], stacks[id] = id, stack
			}

			item.Identifier = id
		}

		resolved = append(resolved, item)
	}

	return resolved, stacks, nil
}

// onlyStack returns the ID of the stack that the realms cover, or "" if they
// cover more than one or a whole organisation.
func onlyStack(realms []realm) string {
	id := ""

	for _, item := range realms {
		if item.Type != "stack" || id != "" && item.Identifier != id {
			return ""
		}

		id = item.Identifier
	}

	return id
}

// whereToUse returns the fields of a response that say where its token works.
// stack is nil if it is not known yet.
func (c *client) whereToUse(ctx context.Context, cfg *config, t target, stack *cloudStack, realms []realm) (map[string]any, error) {
	if cfg.Mode == modeGrafana {
		return map[string]any{"url": cfg.URL}, nil
	}

	name := t.Stack
	if t.Type == typeAccessPolicy {
		name = onlyStack(realms)
	}

	if name == "" {
		return nil, nil
	}

	if stack == nil {
		var err error
		if stack, err = c.wantStack(ctx, name); stack == nil {
			return nil, err
		}
	}

	if t.Type == typeAccessPolicy {
		return c.endpoints(ctx, stack)
	}

	return map[string]any{"url": strings.TrimRight(stack.URL, "/")}, nil
}
