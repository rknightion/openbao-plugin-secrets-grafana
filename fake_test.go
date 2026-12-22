package grafanasecrets

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const parentValue = "parent-credential-value"

type fakeToken struct {
	ID, Name, Value string
	Expires         time.Time // zero for never
}

type fakeIdentity struct {
	ID, Name string
	Body     map[string]any
	Tokens   []*fakeToken
	Disabled bool
}

type fakeTeam struct {
	Name    string
	Members []string
}

// fakeGrafana serves the service account API of an instance, the same API
// through the Cloud API's /instances/{stack} prefix, and the access policy API.
// Places are "" for the instance, a stack slug, or "region/<slug>".
type fakeGrafana struct {
	*httptest.Server

	// stack is the own address of the stack "example". Only there, and on the
	// instance, are teams and RBAC roles.
	stack    *httptest.Server
	stackURL string
	teams    []*fakeTeam
	// rbac maps names of RBAC roles to accounts. nil is a Grafana without them.
	rbac map[string][]string

	mu     sync.Mutex
	now    func() time.Time
	places map[string][]*fakeIdentity
	nextID int
	calls  []string
	// status makes an operation fail. Keys are "METHOD kind", where kind is
	// identity or token, optionally followed by " place".
	status map[string]int
	// late makes creates of a kind answer 504 and happen only in finishLate.
	late    map[string]bool
	pending []func()
	// fresh makes this many token creates answer 400 first.
	fresh int
	// slow runs while a token is being created.
	slow func()
	// before runs at the start of every call, and may hold it up.
	before func()
	// pageSize caps every page.
	pageSize int
	// cutShort ends every search early while still saying that there is more.
	cutShort bool
}

func newFake(t *testing.T) *fakeGrafana {
	t.Helper()

	f := &fakeGrafana{
		now:      time.Now,
		places:   map[string][]*fakeIdentity{},
		nextID:   100,
		status:   map[string]int{},
		late:     map[string]bool{},
		pageSize: 100,
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(w, r, false) }))
	t.Cleanup(f.Close)

	f.stack = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.serve(w, r, true) }))
	t.Cleanup(f.stack.Close)
	f.stackURL = f.stack.URL + "/"

	return f
}

func (f *fakeGrafana) seed(place, name string, tokens ...*fakeToken) *fakeIdentity {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.nextID++
	identity := &fakeIdentity{ID: strconv.Itoa(f.nextID), Name: name, Tokens: tokens}
	f.places[place] = append(f.places[place], identity)

	return identity
}

func (f *fakeGrafana) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()

	change()
}

func (f *fakeGrafana) finishLate() {
	f.set(func() {
		for _, create := range f.pending {
			create()
		}

		f.pending = nil
	})
}

// names lists "identity" and "identity/token" for everything in a place.
func (f *fakeGrafana) names(place string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	names := []string{}

	for _, identity := range f.places[place] {
		names = append(names, identity.Name)
		for _, token := range identity.Tokens {
			names = append(names, identity.Name+"/"+token.Name)
		}
	}

	return names
}

func (f *fakeGrafana) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.calls)
}

func (f *fakeGrafana) known(value string) bool {
	if value == parentValue {
		return true
	}

	for _, identities := range f.places {
		for _, identity := range identities {
			for _, token := range identity.Tokens {
				if token.Value == value && (token.Expires.IsZero() || f.now().Before(token.Expires)) {
					return true
				}
			}
		}
	}

	return false
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func complain(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]any{"message": message})
}

type fakeCall struct {
	place, kind, id, tokenID string
	cloud, policy            bool
}

func parseCall(r *http.Request) (fakeCall, bool) {
	path := r.URL.Path
	call := fakeCall{kind: "identity"}

	if rest, ok := strings.CutPrefix(path, "/api/teams/"); ok {
		call.kind = "team"
		call.id = strings.TrimSuffix(strings.TrimSuffix(rest, "search"), "/members")

		return call, true
	}

	if rest, ok := strings.CutPrefix(path, "/api/access-control/"); ok {
		call.kind = "rbac"
		call.id = strings.TrimSuffix(strings.TrimPrefix(rest, "users/"), "/roles")

		return call, true
	}

	if rest, ok := strings.CutPrefix(path, "/v1/"); ok {
		kind, id, _ := strings.Cut(rest, "/")
		call.cloud, call.policy, call.id = true, true, id
		call.place = "region/" + r.URL.Query().Get("region")

		if kind == "tokens" {
			call.kind, call.tokenID, call.id = "token", id, r.URL.Query().Get("accessPolicyId")
		}

		return call, true
	}

	if rest, ok := strings.CutPrefix(path, "/instances/"); ok {
		call.cloud = true
		call.place, path, _ = strings.Cut(rest, "/")

		if path == "" || path == "connections" {
			call.kind, call.id = "stack", path

			return call, true
		}

		path = "/" + path
	}

	rest, ok := strings.CutPrefix(path, "/api/serviceaccounts")
	if !ok {
		return call, false
	}

	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if parts[0] != "search" {
		call.id = parts[0]
	}

	if len(parts) > 1 {
		call.kind = "token"
	}

	if len(parts) > 2 {
		call.tokenID = parts[2]
	}

	return call, true
}

func (f *fakeGrafana) serve(w http.ResponseWriter, r *http.Request, atStack bool) {
	f.mu.Lock()
	before := f.before
	f.mu.Unlock()

	if before != nil {
		before()
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	call, ok := parseCall(r)
	if !ok {
		complain(w, http.StatusNotFound, "no such route")

		return
	}

	if atStack {
		call.place = "example"
	}

	operation := r.Method + " " + call.kind
	f.calls = append(f.calls, operation+" "+call.place)

	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !f.known(token) || atStack && token == parentValue {
		complain(w, http.StatusUnauthorized, "invalid API key")

		return
	}

	if call.policy && r.Method != http.MethodGet && r.Header.Get("X-Request-Id") == "" {
		complain(w, http.StatusBadRequest, "x-request-id is required")

		return
	}

	for _, key := range []string{operation, operation + " " + call.place, "ANY " + call.place} {
		status := f.status[key]
		if status == 0 {
			continue
		}

		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}

		if status == http.StatusFound {
			w.Header().Set("Location", "https://elsewhere.example.com/")
		}

		complain(w, status, "the fake was told to fail")

		return
	}

	switch call.kind {
	case "stack":
		f.describeStack(w, call)

		return
	case "team":
		f.team(w, r, call)

		return
	case "rbac":
		f.rbacRole(w, r, call)

		return
	}

	switch r.Method {
	case http.MethodGet:
		f.list(w, r, call)
	case http.MethodPost:
		f.create(w, r, call)
	case http.MethodDelete:
		f.remove(w, call)
	}
}

func (f *fakeGrafana) describeStack(w http.ResponseWriter, call fakeCall) {
	if call.place != "example" && call.place != "123456" {
		complain(w, http.StatusConflict, "Value must be id or slug")

		return
	}

	if call.id == "connections" {
		reply(w, http.StatusOK, map[string]any{"otlpHttpUrl": "https://otlp.example.com"})

		return
	}

	reply(w, http.StatusOK, map[string]any{
		"id": 123456, "url": f.stackURL,
		"hmInstancePromId": 11, "hmInstancePromUrl": "https://prometheus.example.com",
		"hlInstanceId": 22, "hlInstanceUrl": "https://loki.example.com",
		"htInstanceId": 33, "htInstanceUrl": "https://tempo.example.com",
		"hpInstanceId": 44, "hpInstanceUrl": "https://pyroscope.example.com",
		"agentManagementInstanceId": 55, "agentManagementInstanceUrl": "https://fleet.example.com",
	})
}

func (f *fakeGrafana) team(w http.ResponseWriter, r *http.Request, call fakeCall) {
	if r.Method == http.MethodGet {
		found := []map[string]any{}

		for i, team := range f.teams {
			if strings.EqualFold(team.Name, r.URL.Query().Get("name")) {
				found = append(found, map[string]any{"id": i + 1, "name": team.Name})
			}
		}

		reply(w, http.StatusOK, map[string]any{"teams": found})

		return
	}

	var body struct {
		UserID int64 `json:"userId"`
	}

	id, _ := strconv.Atoi(call.id)
	if json.NewDecoder(r.Body).Decode(&body) != nil || body.UserID == 0 || id < 1 || id > len(f.teams) {
		complain(w, http.StatusBadRequest, "bad request")

		return
	}

	f.teams[id-1].Members = append(f.teams[id-1].Members, strconv.FormatInt(body.UserID, 10))
	complain(w, http.StatusOK, "Member added to Team")
}

func (f *fakeGrafana) rbacRole(w http.ResponseWriter, r *http.Request, call fakeCall) {
	if f.rbac == nil {
		complain(w, http.StatusNotFound, "Not found")

		return
	}

	if r.Method == http.MethodGet {
		found := []map[string]any{}
		for name := range f.rbac {
			found = append(found, map[string]any{"uid": "uid-" + name, "name": name})
		}

		reply(w, http.StatusOK, found)

		return
	}

	var body struct {
		RoleUIDs []string `json:"roleUids"`
	}

	_ = json.NewDecoder(r.Body).Decode(&body)

	for _, uid := range body.RoleUIDs {
		name := strings.TrimPrefix(uid, "uid-")
		f.rbac[name] = append(f.rbac[name], call.id)
	}

	complain(w, http.StatusOK, "roles have been updated")
}

func (f *fakeGrafana) identity(place, id string) *fakeIdentity {
	for _, identity := range f.places[place] {
		if identity.ID == id {
			return identity
		}
	}

	return nil
}

func (f *fakeGrafana) list(w http.ResponseWriter, r *http.Request, call fakeCall) {
	query := r.URL.Query()

	type item struct {
		ID         any    `json:"id"`
		Name       string `json:"name"`
		IsDisabled bool   `json:"isDisabled"`
		Status     string `json:"status,omitempty"`
		// One of these for each kind of token, null for no expiry.
		Expiration *string `json:"expiration"`
		ExpiresAt  *string `json:"expiresAt"`
		Realms     any     `json:"realms,omitempty"`
	}

	items := []item{}
	add := func(id, name string, disabled bool) {
		if call.policy {
			status := "active"
			if disabled {
				status = "inactive"
			}

			items = append(items, item{ID: id, Name: name, Status: status})

			return
		}

		number, _ := strconv.Atoi(id)
		items = append(items, item{ID: number, Name: name, IsDisabled: disabled})
	}

	if call.kind == "token" {
		identity := f.identity(call.place, call.id)
		if identity == nil && !call.policy {
			complain(w, http.StatusNotFound, "service account not found")

			return
		}

		if identity != nil {
			for _, token := range identity.Tokens {
				add(token.ID, token.Name, false)

				if last := &items[len(items)-1]; !token.Expires.IsZero() {
					expiry := token.Expires.UTC().Format(time.RFC3339)
					if call.policy {
						last.ExpiresAt = &expiry
					} else {
						last.Expiration = &expiry
					}
				}
			}
		}

		if !call.policy {
			reply(w, http.StatusOK, items)

			return
		}
	} else {
		wanted := query.Get("query")
		for _, identity := range f.places[call.place] {
			// The instance matches part of a name, and so does this fake's
			// Cloud side, to be stricter than the real one.
			if strings.Contains(identity.Name, wanted+query.Get("name")) {
				add(identity.ID, identity.Name, identity.Disabled)
				items[len(items)-1].Realms = identity.Body["realms"]
			}
		}
	}

	if call.policy {
		start, _ := strconv.Atoi(query.Get("pageCursor"))
		end := min(start+f.pageSize, len(items))
		pagination := map[string]any{"pageCursor": nil, "nextPage": nil}

		if end < len(items) {
			pagination = map[string]any{"pageCursor": strconv.Itoa(end), "nextPage": "/v1/next"}
		}

		if f.cutShort {
			end = start
			pagination = map[string]any{"pageCursor": query.Get("pageCursor"), "nextPage": "/v1/next"}
		}

		reply(w, http.StatusOK, map[string]any{
			"items": items[start:end], "metadata": map[string]any{"pagination": pagination},
		})

		return
	}

	page, _ := strconv.Atoi(query.Get("page"))
	start := min((page-1)*f.pageSize, len(items))
	end := min(start+f.pageSize, len(items))

	if f.cutShort {
		end = start
	}

	reply(w, http.StatusOK, map[string]any{"totalCount": len(items), "serviceAccounts": items[start:end]})
}

func (f *fakeGrafana) create(w http.ResponseWriter, r *http.Request, call fakeCall) {
	body := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&body)

	name, _ := body["name"].(string)

	if call.kind == "token" && f.fresh > 0 {
		f.fresh--
		complain(w, http.StatusBadRequest, "service account not ready")

		return
	}

	f.nextID++
	id := strconv.Itoa(f.nextID)

	var (
		answer map[string]any
		apply  func()
	)

	if call.kind == "identity" {
		answer = map[string]any{"id": f.nextID, "name": name}
		apply = func() {
			f.places[call.place] = append(f.places[call.place], &fakeIdentity{ID: id, Name: name, Body: body})
		}
	} else {
		if call.policy {
			call.id, _ = body["accessPolicyId"].(string)
		}

		identity := f.identity(call.place, call.id)
		if identity == nil {
			complain(w, http.StatusNotFound, "no such identity")

			return
		}

		token := &fakeToken{ID: id, Name: name, Value: fmt.Sprintf("value-of-%s-%s", name, id)}
		if seconds, _ := body["secondsToLive"].(float64); seconds > 0 {
			token.Expires = f.now().Add(time.Duration(seconds) * time.Second)
		}

		if at, ok := body["expiresAt"].(string); ok {
			token.Expires, _ = time.Parse(time.RFC3339, at)
		}

		if f.slow != nil {
			f.slow()
		}

		answer = map[string]any{"id": f.nextID, "name": name, "key": token.Value, "token": token.Value}
		apply = func() { identity.Tokens = append(identity.Tokens, token) }
	}

	if call.policy {
		answer["id"] = id
	}

	if f.late[call.kind] {
		f.pending = append(f.pending, apply)
		complain(w, http.StatusGatewayTimeout, "timed out")

		return
	}

	apply()

	status := http.StatusCreated
	if call.cloud {
		status = http.StatusOK
	}

	reply(w, status, answer)
}

func (f *fakeGrafana) remove(w http.ResponseWriter, call fakeCall) {
	removed := false

	if call.kind == "identity" {
		f.places[call.place] = slices.DeleteFunc(f.places[call.place], func(i *fakeIdentity) bool {
			match := i.ID == call.id
			removed = removed || match

			return match
		})
	} else {
		for _, identity := range f.places[call.place] {
			identity.Tokens = slices.DeleteFunc(identity.Tokens, func(t *fakeToken) bool {
				match := t.ID == call.tokenID && (call.policy || identity.ID == call.id)
				removed = removed || match

				return match
			})
		}
	}

	switch {
	case !removed:
		complain(w, http.StatusNotFound, "not found")
	case call.cloud:
		w.WriteHeader(http.StatusNoContent)
	default:
		complain(w, http.StatusOK, "deleted")
	}
}
