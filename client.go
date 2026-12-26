package grafanasecrets

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	requestTimeout  = 10 * time.Second
	maxResponseSize = 32 << 20
	accountPageSize = 100
	policyPageSize  = "500"
	freshRetries    = 3
)

// target says where a credential lives.
type target struct {
	Type   string `json:"type"`
	Stack  string `json:"stack,omitempty"`
	Region string `json:"region,omitempty"`
}

// object is an identity or a token as Grafana lists it.
type object struct {
	ID   string
	Name string
	// Disabled identities still get tokens, but Grafana refuses to accept them.
	Disabled bool
	// Expires is in Unix seconds. 0 means never.
	Expires int64
	// Realms are where an access policy applies.
	Realms []realm
}

// unixTime reads a time from Grafana. One it cannot read counts as none, because
// cleaning up uses the same lists and must not fail over it.
func unixTime(value string) int64 {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return 0
	}

	return parsed.Unix()
}

// policySpec is what a new access policy may do.
type policySpec struct {
	Scopes         []string
	Realms         []realm
	AllowedSubnets []string
}

// apiError is a failed call. Status is 0 when no response arrived.
type apiError struct {
	Operation  string
	Status     int
	Message    string
	RetryAfter string
}

func (e *apiError) Error() string {
	var s strings.Builder

	fmt.Fprintf(&s, "grafana: %s", e.Operation)

	if e.Status != 0 {
		fmt.Fprintf(&s, ": HTTP %d", e.Status)
	}

	if e.Message != "" {
		fmt.Fprintf(&s, ": %s", e.Message)
	}

	if e.RetryAfter != "" {
		fmt.Fprintf(&s, " (retry after %s)", e.RetryAfter)
	}

	return s.String()
}

func statusOf(err error) int {
	var e *apiError
	if errors.As(err, &e) {
		return e.Status
	}

	return 0
}

// refused reports whether Grafana clearly did not do what was asked. After any
// other failure it may have, or may still.
func refused(err error) bool {
	status := statusOf(err)

	return status >= 300 && status < 500
}

// codedError gives a caller of OpenBao a useful HTTP status.
func codedError(err error) error {
	var e *apiError
	if !errors.As(err, &e) {
		return err
	}

	if e.Status == http.StatusTooManyRequests {
		return logical.CodedError(http.StatusTooManyRequests, err.Error())
	}

	return logical.CodedError(http.StatusBadGateway, err.Error())
}

// client talks to one Grafana instance or to the Grafana Cloud API. The Cloud
// API passes /instances/{stack}/api/... to that stack's Grafana, so both offer
// the same service account calls.
type client struct {
	base      string
	token     string
	userAgent string
	http      *http.Client
	metrics   *metrics
	retryWait time.Duration
}

func (b *backend) newClient(cfg *config) (*client, error) {
	transport, err := b.transportFor(cfg)
	if err != nil {
		return nil, err
	}

	return &client{
		base:      cfg.URL,
		token:     cfg.Token,
		userAgent: "openbao-plugin-secrets-grafana/" + b.version,
		metrics:   b.metrics,
		retryWait: b.retryWait,
		http: &http.Client{
			Transport: transport,
			Timeout:   requestTimeout,
			// A redirect would send the parent credential somewhere the
			// operator did not name.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// transportFor keeps one connection pool, and replaces it if the TLS settings
// change.
func (b *backend) transportFor(cfg *config) (*http.Transport, error) {
	b.transportMu.Lock()
	defer b.transportMu.Unlock()

	settings := tlsSettings{caCert: cfg.CACert, minVersion: cfg.TLSMinVersion}
	if b.transport != nil && b.transportTLS == settings {
		return b.transport, nil
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}

	if cfg.TLSMinVersion == tls12 {
		// The operator asked for this, for a Grafana that cannot use 1.3.
		transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	}

	if cfg.CACert != "" {
		pool, err := caPool(cfg.CACert)
		if err != nil {
			return nil, err
		}

		transport.TLSClientConfig.RootCAs = pool
	}

	if b.transport != nil {
		b.transport.CloseIdleConnections()
	}

	b.transport, b.transportTLS = transport, settings

	return transport, nil
}

type tlsSettings struct {
	caCert     string
	minVersion string
}

func caPool(caCert string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caCert)) {
		return nil, errors.New("ca_cert holds no PEM certificate")
	}

	return pool, nil
}

func (c *client) do(ctx context.Context, operation, method, path string, query url.Values, in, out any) error {
	address := c.base + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}

	var body io.Reader

	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("grafana: %s: %w", operation, err)
		}

		body = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, address, body) //nolint:gosec // the operator sets the address in config
	if err != nil {
		return fmt.Errorf("grafana: %s: %w", operation, err)
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if method != http.MethodGet {
		// The access policy API refuses writes without one.
		req.Header.Set("X-Request-Id", requestID())
	}

	resp, err := c.http.Do(req) //nolint:gosec // as above; redirects are not followed
	if err != nil {
		c.metrics.upstream(operation, 0)

		return &apiError{Operation: operation, Message: err.Error()}
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do about it

	c.metrics.upstream(operation, resp.StatusCode)

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return c.failure(operation, resp, raw)
	}

	if out == nil {
		return nil
	}

	if readErr != nil {
		return &apiError{Operation: operation, Message: "reading the response: " + readErr.Error()}
	}

	if err := json.Unmarshal(raw, out); err != nil {
		// The body may hold a token, so it stays out of the message.
		return &apiError{Operation: operation, Message: "the response is not the expected JSON; check url"}
	}

	return nil
}

func (c *client) failure(operation string, resp *http.Response, raw []byte) error {
	e := &apiError{
		Operation:  operation,
		Status:     resp.StatusCode,
		RetryAfter: resp.Header.Get("Retry-After"),
	}

	if location := resp.Header.Get("Location"); location != "" && resp.StatusCode < 400 {
		e.Message = "redirects are not followed; set url to the final address: " + location

		return e
	}

	var body struct {
		Message string `json:"message"`
	}

	if json.Unmarshal(raw, &body) == nil {
		message := strings.ReplaceAll(body.Message, c.token, "[token]")
		if len(message) > 500 {
			message = message[:500]
		}

		e.Message = message
	}

	return e
}

// incomplete is for a search that ended before Grafana's own count or paging
// says it should. Not finding a credential in it proves nothing.
func incomplete(operation string) error {
	return &apiError{Operation: operation, Message: "Grafana returned an incomplete list"}
}

func requestID() string {
	id := make([]byte, 16)
	_, _ = rand.Read(id) // never fails

	return hex.EncodeToString(id)
}

// Both credential types.

// findIdentity looks for a service account or access policy by its exact name.
// It returns nil only after a complete search.
func (c *client) findIdentity(ctx context.Context, t target, name string) (*object, error) {
	if t.Type == typeAccessPolicy {
		return c.findPolicy(ctx, t.Region, name)
	}

	return c.findAccount(ctx, t.Stack, name)
}

func (c *client) deleteIdentity(ctx context.Context, t target, id string) error {
	if t.Type == typeAccessPolicy {
		return c.remove(ctx, "delete_policy", "/v1/accesspolicies/"+url.PathEscape(id), regionQuery(t.Region))
	}

	return c.remove(ctx, "delete_account", accountsPath(t.Stack)+"/"+url.PathEscape(id), nil)
}

// findToken looks for a token of an identity by its exact name, expired tokens
// included.
func (c *client) findToken(ctx context.Context, t target, identityID, name string) (*object, error) {
	if t.Type == typeAccessPolicy {
		return findCloud(c.policyTokenItems(ctx, t.Region, identityID), name)
	}

	tokens, err := c.accountTokens(ctx, t.Stack, identityID)
	if err != nil {
		return nil, err
	}

	return byName(tokens, name), nil
}

// createToken makes a token. A lifetime of 0 means no expiry.
func (c *client) createToken(ctx context.Context, t target, identityID, name string, lifetime time.Duration, now time.Time) (*object, string, error) {
	if t.Type == typeAccessPolicy {
		return c.createPolicyToken(ctx, t.Region, identityID, name, lifetime, now)
	}

	return c.createAccountToken(ctx, t.Stack, identityID, name, lifetime)
}

func (c *client) deleteToken(ctx context.Context, t target, identityID, id string) error {
	if t.Type == typeAccessPolicy {
		return c.remove(ctx, "delete_policy_token", "/v1/tokens/"+url.PathEscape(id), regionQuery(t.Region))
	}

	return c.remove(ctx, "delete_account_token",
		accountsPath(t.Stack)+"/"+url.PathEscape(identityID)+"/tokens/"+url.PathEscape(id), nil)
}

// remove deletes something that a search just found, so 404 means that another
// attempt got there first.
func (c *client) remove(ctx context.Context, operation, path string, query url.Values) error {
	err := c.do(ctx, operation, http.MethodDelete, path, query, nil, nil)
	if statusOf(err) == http.StatusNotFound {
		return nil
	}

	return err
}

func byName(objects []object, name string) *object {
	for _, o := range objects {
		if o.Name == name {
			return &o
		}
	}

	return nil
}

// Service accounts.

func accountsPath(stack string) string {
	if stack == "" {
		return "/api/serviceaccounts"
	}

	return "/instances/" + url.PathEscape(stack) + "/api/serviceaccounts"
}

type numbered struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Key        string `json:"key"`
	IsDisabled bool   `json:"isDisabled"`
	Expiration string `json:"expiration"`
}

func (n numbered) object() *object {
	return &object{ID: strconv.FormatInt(n.ID, 10), Name: n.Name, Disabled: n.IsDisabled, Expires: unixTime(n.Expiration)}
}

func (c *client) findAccount(ctx context.Context, stack, name string) (*object, error) {
	for page, seen := 1, 0; ; page++ {
		var out struct {
			TotalCount      int        `json:"totalCount"`
			ServiceAccounts []numbered `json:"serviceAccounts"`
		}

		query := url.Values{
			"query":   {name},
			"perpage": {strconv.Itoa(accountPageSize)},
			"page":    {strconv.Itoa(page)},
		}

		err := c.do(ctx, "find_account", http.MethodGet, accountsPath(stack)+"/search", query, nil, &out)
		if err != nil {
			return nil, err
		}

		for _, account := range out.ServiceAccounts {
			if account.Name == name {
				return account.object(), nil
			}
		}

		seen += len(out.ServiceAccounts)
		if seen >= out.TotalCount {
			return nil, nil
		}

		if len(out.ServiceAccounts) == 0 {
			return nil, incomplete("find_account")
		}
	}
}

func (c *client) createAccount(ctx context.Context, stack, name, role string) (*object, error) {
	in := map[string]any{"name": name, "role": role, "isDisabled": false}

	var out numbered
	if err := c.do(ctx, "create_account", http.MethodPost, accountsPath(stack), nil, in, &out); err != nil {
		return nil, err
	}

	if out.ID == 0 {
		return nil, &apiError{Operation: "create_account", Message: "the response has no ID"}
	}

	return out.object(), nil
}

func (c *client) accountTokens(ctx context.Context, stack, accountID string) ([]object, error) {
	var out []numbered

	path := accountsPath(stack) + "/" + url.PathEscape(accountID) + "/tokens"
	if err := c.do(ctx, "list_account_tokens", http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}

	tokens := make([]object, 0, len(out))
	for _, token := range out {
		tokens = append(tokens, *token.object())
	}

	return tokens, nil
}

func (c *client) createAccountToken(ctx context.Context, stack, accountID, name string, lifetime time.Duration) (*object, string, error) {
	in := map[string]any{"name": name, "secondsToLive": int64(lifetime / time.Second)}
	path := accountsPath(stack) + "/" + url.PathEscape(accountID) + "/tokens"

	var out numbered
	if err := c.do(ctx, "create_account_token", http.MethodPost, path, nil, in, &out); err != nil {
		return nil, "", err
	}

	if out.ID == 0 || out.Key == "" {
		return nil, "", &apiError{Operation: "create_account_token", Message: "the response has no token"}
	}

	return out.object(), out.Key, nil
}

// Access policies.

type identified struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Token     string  `json:"token"`
	Status    string  `json:"status"`
	ExpiresAt string  `json:"expiresAt"`
	Realms    []realm `json:"realms"`
}

func (item identified) object() *object {
	return &object{ID: item.ID, Name: item.Name, Disabled: item.Status == "inactive", Expires: unixTime(item.ExpiresAt), Realms: item.Realms}
}

func regionQuery(region string) url.Values {
	return url.Values{"region": {region}}
}

func (c *client) findPolicy(ctx context.Context, region, name string) (*object, error) {
	query := regionQuery(region)
	query.Set("name", name)

	return findCloud(c.listCloud(ctx, "find_policy", "/v1/accesspolicies", query), name)
}

func (c *client) policyTokens(ctx context.Context, region, policyID string) ([]object, error) {
	var tokens []object
	for item, err := range c.policyTokenItems(ctx, region, policyID) {
		if err != nil {
			return nil, err
		}

		tokens = append(tokens, *item.object())
	}

	return tokens, nil
}

func (c *client) policyTokenItems(ctx context.Context, region, policyID string) iter.Seq2[identified, error] {
	query := regionQuery(region)
	query.Set("accessPolicyId", policyID)
	query.Set("includeExpired", "true")

	return c.listCloud(ctx, "list_policy_tokens", "/v1/tokens", query)
}

// findCloud returns a miss only after every page has been read successfully.
func findCloud(items iter.Seq2[identified, error], name string) (*object, error) {
	for item, err := range items {
		if err != nil {
			return nil, err
		}

		if item.Name == name {
			return item.object(), nil
		}
	}

	return nil, nil
}

func (c *client) listCloud(ctx context.Context, operation, path string, query url.Values) iter.Seq2[identified, error] {
	return func(yield func(identified, error) bool) {
		query.Set("pageSize", policyPageSize)
		query.Del("pageCursor")
		seen := make(map[string]struct{})

		for {
			var out struct {
				Items    []identified `json:"items"`
				Metadata struct {
					Pagination struct {
						PageCursor string `json:"pageCursor"`
						NextPage   string `json:"nextPage"`
					} `json:"pagination"`
				} `json:"metadata"`
			}

			if err := c.do(ctx, operation, http.MethodGet, path, query, nil, &out); err != nil {
				yield(identified{}, err)

				return
			}

			if out.Items == nil {
				yield(identified{}, &apiError{Operation: operation, Message: "the response has no items; check url"})

				return
			}

			for _, item := range out.Items {
				if !yield(item, nil) {
					return
				}
			}

			next := out.Metadata.Pagination
			if next.NextPage == "" {
				return
			}

			if _, repeated := seen[next.PageCursor]; next.PageCursor == "" || repeated {
				yield(identified{}, incomplete(operation))

				return
			}

			seen[next.PageCursor] = struct{}{}
			query.Set("pageCursor", next.PageCursor)
		}
	}
}

func (c *client) createPolicy(ctx context.Context, region, name string, spec policySpec) (*object, error) {
	in := map[string]any{
		"name":        name,
		"displayName": name,
		"scopes":      spec.Scopes,
		"realms":      spec.Realms,
	}

	if len(spec.AllowedSubnets) > 0 {
		in["conditions"] = map[string]any{"allowedSubnets": spec.AllowedSubnets}
	}

	var out identified
	if err := c.do(ctx, "create_policy", http.MethodPost, "/v1/accesspolicies", regionQuery(region), in, &out); err != nil {
		return nil, err
	}

	if out.ID == "" {
		return nil, &apiError{Operation: "create_policy", Message: "the response has no ID"}
	}

	return &object{ID: out.ID, Name: out.Name}, nil
}

func (c *client) createPolicyToken(ctx context.Context, region, policyID, name string, lifetime time.Duration, now time.Time) (*object, string, error) {
	in := map[string]any{"accessPolicyId": policyID, "name": name, "displayName": name}
	if lifetime > 0 {
		in["expiresAt"] = now.Add(lifetime).UTC().Format(time.RFC3339)
	}

	var out identified
	if err := c.do(ctx, "create_policy_token", http.MethodPost, "/v1/tokens", regionQuery(region), in, &out); err != nil {
		return nil, "", err
	}

	if out.ID == "" || out.Token == "" {
		return nil, "", &apiError{Operation: "create_policy_token", Message: "the response has no token"}
	}

	return &object{ID: out.ID, Name: out.Name}, out.Token, nil
}

// retryOn repeats a call that Grafana answers with the given status for a short
// time after creating something the call depends on.
func (c *client) retryOn(ctx context.Context, status int, call func() error) error {
	err := call()

	for range freshRetries {
		if statusOf(err) != status {
			break
		}

		select {
		case <-ctx.Done():
			return err
		case <-time.After(c.retryWait):
		}

		err = call()
	}

	return err
}
