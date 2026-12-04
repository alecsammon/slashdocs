package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/razorpay/slashdocs/api/internal/auth"
	"github.com/razorpay/slashdocs/api/internal/repo"
	"github.com/razorpay/slashdocs/api/internal/server"
)

const scimTestToken = "scim-test-token-0123456789abcdef0123456789" //nolint:gosec // G101: fabricated test token, not a credential.

func newSCIMTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newConfiguredTestEnv(t, server.Config{
		Environment: "test",
		AppOrigin:   "https://app.example",
		Deployment:  server.DeploymentOrg,
		SCIMToken:   scimTestToken,
	})
}

func scimDo(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, h, method, path, body, map[string]string{
		"Authorization": "Bearer " + scimTestToken,
		"Content-Type":  "application/scim+json",
	})
}

type scimTestUser struct {
	ID         string `json:"id"`
	UserName   string `json:"userName"`
	ExternalID string `json:"externalId"`
	Active     bool   `json:"active"`
	Name       struct {
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
	DisplayName string `json:"displayName"`
	Emails      []struct {
		Value string `json:"value"`
	} `json:"emails"`
}

func decodeSCIM[T any](t *testing.T, rr *httptest.ResponseRecorder) T {
	t.Helper()
	if got := rr.Header().Get("Content-Type"); got != "application/scim+json" {
		t.Fatalf("Content-Type = %q, want application/scim+json", got)
	}
	var v T
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %s: %v", rr.Body.String(), err)
	}
	return v
}

func searchUserEmails(t *testing.T, e *testEnv, q string) []string {
	t.Helper()
	rr := do(t, e.h, http.MethodGet, "/v1/users?q="+q, "", map[string]string{"X-Test-Principal": principalHeader(fixtureOwner)})
	assertStatus(t, rr, http.StatusOK)
	var out struct {
		Items []auth.Principal `json:"items"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	emails := []string{}
	for _, p := range out.Items {
		emails = append(emails, p.Email)
	}
	return emails
}

func TestSCIMRequiresTheToken(t *testing.T) {
	e := newSCIMTestEnv(t)
	for _, header := range []string{"", "Bearer wrong", scimTestToken, "Basic " + scimTestToken} {
		rr := do(t, e.h, http.MethodGet, "/scim/v2/Users", "", map[string]string{"Authorization": header})
		assertStatus(t, rr, http.StatusUnauthorized)
	}

	off := newTestEnv(t)
	rr := do(t, off.h, http.MethodGet, "/scim/v2/Users", "", map[string]string{"Authorization": "Bearer " + scimTestToken})
	if rr.Code == http.StatusOK {
		t.Fatal("SCIM answered without SLASHDOCS_SCIM_TOKEN")
	}
}

// TestSCIMOktaProvisioningFlow follows what Okta sends when a user is
// assigned to the app, then unassigned.
func TestSCIMOktaProvisioningFlow(t *testing.T) {
	e := newSCIMTestEnv(t)

	// Okta looks for the user first.
	rr := scimDo(t, e.h, http.MethodGet, `/scim/v2/Users?filter=userName%20eq%20%22new.starter%40example.com%22&startIndex=1&count=100`, "")
	assertStatus(t, rr, http.StatusOK)
	list := decodeSCIM[struct {
		TotalResults int `json:"totalResults"`
	}](t, rr)
	if list.TotalResults != 0 {
		t.Fatalf("totalResults = %d, want 0", list.TotalResults)
	}

	rr = scimDo(t, e.h, http.MethodPost, "/scim/v2/Users", `{
	  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
	  "userName": "new.starter@example.com",
	  "name": {"givenName": "New", "familyName": "Starter"},
	  "emails": [{"primary": true, "value": "new.starter@example.com", "type": "work"}],
	  "displayName": "New Starter",
	  "locale": "en-US",
	  "externalId": "00u1abcd",
	  "groups": [],
	  "password": "ignored",
	  "active": true
	}`)
	assertStatus(t, rr, http.StatusCreated)
	created := decodeSCIM[scimTestUser](t, rr)
	if created.ID == "" || !created.Active || created.ExternalID != "00u1abcd" || created.Name.GivenName != "New" {
		t.Fatalf("created = %+v", created)
	}
	if got, want := rr.Header().Get("Location"), "https://app.example/scim/v2/Users/"+created.ID; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}

	// People can now find and share with the user, before they sign in.
	if got := searchUserEmails(t, e, "starter"); len(got) != 1 || got[0] != "new.starter@example.com" {
		t.Fatalf("people search = %v, want the provisioned user", got)
	}
	rr = do(t, e.h, http.MethodPost, "/v1/documents/"+e.doc.ID+"/grants", `{
	  "principal": {"type": "user", "email": "new.starter@example.com"},
	  "role": "viewer"
	}`, map[string]string{"Content-Type": "application/json", "X-Test-Principal": principalHeader(fixtureOwner)})
	assertStatus(t, rr, http.StatusCreated)

	rr = scimDo(t, e.h, http.MethodPost, "/scim/v2/Users", `{"userName": "new.starter@example.com", "active": true}`)
	assertStatus(t, rr, http.StatusConflict)
	if got := decodeSCIM[map[string]any](t, rr)["scimType"]; got != "uniqueness" {
		t.Fatalf("scimType = %v, want uniqueness", got)
	}

	// Okta deactivates with a replace that has no path.
	rr = scimDo(t, e.h, http.MethodPatch, "/scim/v2/Users/"+created.ID, `{
	  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
	  "Operations": [{"op": "replace", "value": {"active": false}}]
	}`)
	assertStatus(t, rr, http.StatusOK)
	if u := decodeSCIM[scimTestUser](t, rr); u.Active || u.UserName != "new.starter@example.com" || u.Name.FamilyName != "Starter" {
		t.Fatalf("deactivated = %+v; want inactive with other attributes kept", u)
	}
	if got := searchUserEmails(t, e, "starter"); len(got) != 0 {
		t.Fatalf("people search after deactivation = %v, want nobody", got)
	}

	rr = scimDo(t, e.h, http.MethodGet, "/scim/v2/Users/"+created.ID, "")
	assertStatus(t, rr, http.StatusOK)
	if u := decodeSCIM[scimTestUser](t, rr); u.Active {
		t.Fatalf("get after deactivation = %+v", u)
	}
}

// TestSCIMEntraPatch covers the PATCH that Entra ID sends: one operation per
// attribute, a path with a value filter, "False" as a string, and attributes
// that slashdocs does not store.
func TestSCIMEntraPatch(t *testing.T) {
	e := newSCIMTestEnv(t)
	rr := scimDo(t, e.h, http.MethodPost, "/scim/v2/Users", `{
	  "userName": "Entra.User@example.com",
	  "externalId": "entra-1",
	  "active": true,
	  "name": {"givenName": "Entra", "familyName": "User"},
	  "emails": [{"type": "work", "value": "entra.user@example.com", "primary": true}]
	}`)
	assertStatus(t, rr, http.StatusCreated)
	id := decodeSCIM[scimTestUser](t, rr).ID

	rr = scimDo(t, e.h, http.MethodPatch, "/scim/v2/Users/"+id, `{
	  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
	  "Operations": [
	    {"op": "Replace", "path": "name.givenName", "value": "Renamed"},
	    {"op": "Replace", "path": "emails[type eq \"work\"].value", "value": "renamed@example.com"},
	    {"op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "Sales"},
	    {"op": "Replace", "path": "active", "value": "False"}
	  ]
	}`)
	assertStatus(t, rr, http.StatusOK)
	u := decodeSCIM[scimTestUser](t, rr)
	if u.Active || u.Name.GivenName != "Renamed" || u.DisplayName != "Renamed User" || len(u.Emails) != 1 || u.Emails[0].Value != "renamed@example.com" {
		t.Fatalf("patched = %+v", u)
	}

	rr = scimDo(t, e.h, http.MethodGet, `/scim/v2/Users?filter=externalId+eq+"entra-1"`, "")
	assertStatus(t, rr, http.StatusOK)
	if got := decodeSCIM[struct {
		TotalResults int `json:"totalResults"`
	}](t, rr).TotalResults; got != 1 {
		t.Fatalf("filter externalId totalResults = %d, want 1", got)
	}

	rr = scimDo(t, e.h, http.MethodDelete, "/scim/v2/Users/"+id, "")
	assertStatus(t, rr, http.StatusNoContent)
	assertStatus(t, scimDo(t, e.h, http.MethodGet, "/scim/v2/Users/"+id, ""), http.StatusNotFound)
}

func TestSCIMLinksUsersWhoSignedInBeforeSCIM(t *testing.T) {
	e := newSCIMTestEnv(t)
	rr := scimDo(t, e.h, http.MethodGet, `/scim/v2/Users?filter=userName%20eq%20%22Viewer%40example.com%22`, "")
	assertStatus(t, rr, http.StatusOK)
	list := decodeSCIM[struct {
		TotalResults int            `json:"totalResults"`
		Resources    []scimTestUser `json:"Resources"`
	}](t, rr)
	if list.TotalResults != 1 || list.Resources[0].ID != fixtureViewer.ID || !list.Resources[0].Active {
		t.Fatalf("filter = %+v; want the signed-in viewer", list)
	}

	rr = scimDo(t, e.h, http.MethodPut, "/scim/v2/Users/"+fixtureViewer.ID, `{
	  "userName": "viewer@example.com", "externalId": "okta-viewer", "active": false,
	  "name": {"givenName": "Vee", "familyName": "Ewer"}
	}`)
	assertStatus(t, rr, http.StatusOK)
	// The viewer keeps their grant, but cannot use it while deactivated.
	if _, err := e.store.ResolveActiveUser(t.Context(), fixtureViewer.ID); err == nil {
		t.Fatal("a deactivated user still authenticates")
	}
}

func TestSCIMRejectsBadRequests(t *testing.T) {
	e := newSCIMTestEnv(t)
	for _, tc := range []struct {
		name, method, path, body string
		status                   int
		scimType                 string
	}{
		{"unsupported filter", http.MethodGet, `/scim/v2/Users?filter=name.familyName+co+"x"`, "", http.StatusBadRequest, "invalidFilter"},
		{"no userName", http.MethodPost, "/scim/v2/Users", `{"emails": [{"value": "a@example.com"}]}`, http.StatusBadRequest, "invalidValue"},
		{"no email", http.MethodPost, "/scim/v2/Users", `{"userName": "no-email"}`, http.StatusBadRequest, "invalidValue"},
		{"not JSON", http.MethodPost, "/scim/v2/Users", `{`, http.StatusBadRequest, "invalidSyntax"},
		{"missing user", http.MethodPatch, "/scim/v2/Users/usr_missing", `{"Operations": []}`, http.StatusNotFound, ""},
		{"remove userName", http.MethodPatch, "/scim/v2/Users/" + fixtureViewer.ID, `{"Operations": [{"op": "remove", "path": "userName"}]}`, http.StatusBadRequest, "mutability"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := scimDo(t, e.h, tc.method, tc.path, tc.body)
			assertStatus(t, rr, tc.status)
			body := decodeSCIM[map[string]any](t, rr)
			if tc.scimType != "" && body["scimType"] != tc.scimType {
				t.Fatalf("scimType = %v, want %s", body["scimType"], tc.scimType)
			}
		})
	}
}

func TestSCIMDiscoveryEndpoints(t *testing.T) {
	e := newSCIMTestEnv(t)
	rr := scimDo(t, e.h, http.MethodGet, "/scim/v2/ServiceProviderConfig", "")
	assertStatus(t, rr, http.StatusOK)
	cfg := decodeSCIM[struct {
		Patch struct {
			Supported bool `json:"supported"`
		} `json:"patch"`
	}](t, rr)
	if !cfg.Patch.Supported {
		t.Fatal("ServiceProviderConfig does not advertise PATCH")
	}
	assertStatus(t, scimDo(t, e.h, http.MethodGet, "/scim/v2/ResourceTypes", ""), http.StatusOK)
}

// TestOIDCSignInClaimsTheSCIMUserAndDeactivationEndsTheSession covers the
// sign-in side: the first sign-in becomes the provisioned user, and a
// deactivated user can neither sign in nor keep using their session.
func TestOIDCSignInClaimsTheSCIMUserAndDeactivationEndsTheSession(t *testing.T) {
	store := newTestStore(t)
	ctx := t.Context()
	provisioned, err := store.SCIMCreateUser(ctx, repo.SCIMUserInput{UserName: "Reviewer@acme.com", Email: "Reviewer@acme.com", Name: "Reviewer", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	h := server.New(server.Config{
		Environment:   "test",
		AppOrigin:     "https://app.example",
		SessionSecret: oauthTestSigningMaterial,
		OIDC:          identityTestOIDC(t, identityTestIssuer, "sub-1"),
	}, server.WithRepository(store), server.WithStateStore(auth.NewStateStore()),
		server.WithAuthenticator(auth.DBAuthenticator{Resolver: store, SessionSecret: oauthTestSigningMaterial})).Handler()

	rr := oidcWebSignIn(t, h)
	assertStatus(t, rr, http.StatusFound)
	if got := sessionUserID(t, rr); got != provisioned.ID {
		t.Fatalf("signed in as %q, want the provisioned user %q", got, provisioned.ID)
	}
	var session string
	for _, c := range rr.Result().Cookies() {
		if c.Name == "slashdocs_session" {
			session = c.Name + "=" + c.Value
		}
	}
	assertStatus(t, do(t, h, http.MethodGet, "/v1/me", "", map[string]string{"Cookie": session}), http.StatusOK)

	if err := store.SCIMDeleteUser(ctx, provisioned.ID); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, do(t, h, http.MethodGet, "/v1/me", "", map[string]string{"Cookie": session}), http.StatusUnauthorized)
	rr = oidcWebSignIn(t, h)
	assertStatus(t, rr, http.StatusForbidden)
	assertJSON(t, rr.Body.Bytes(), `{"error": {"code": "forbidden", "message": "this account is deactivated"}}`)
}
