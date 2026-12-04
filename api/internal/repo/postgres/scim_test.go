package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/razorpay/slashdocs/api/internal/auth"
	"github.com/razorpay/slashdocs/api/internal/repo"
)

func scimInput(email string) repo.SCIMUserInput {
	return repo.SCIMUserInput{
		UserName: email, ExternalID: "ext-" + email, Email: email,
		Name: "New Starter", GivenName: "New", FamilyName: "Starter", Active: true,
	}
}

// TestSCIMProvisionedUserIsFoundBeforeTheirFirstSignIn is the point of SCIM:
// people can find and share with a colleague who has not signed in yet, and
// the colleague's first sign-in claims the same user.
func TestSCIMProvisionedUserIsFoundBeforeTheirFirstSignIn(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)

	created, err := store.SCIMCreateUser(ctx, scimInput("New.Starter@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !created.Active || created.UserName != "New.Starter@example.com" || created.ExternalID != "ext-New.Starter@example.com" {
		t.Fatalf("created = %+v", created)
	}

	found, err := store.SearchUsersByEmail(ctx, "starter")
	if err != nil || len(found) != 1 || found[0].ID != created.ID {
		t.Fatalf("search before sign-in = %+v, %v; want the provisioned user", found, err)
	}
	byEmail, err := store.UserByEmail(ctx, "new.starter@example.com")
	if err != nil || byEmail.ID != created.ID {
		t.Fatalf("share by email before sign-in = %+v, %v; want the provisioned user", byEmail, err)
	}

	// The identity provider spells the email in lower case at sign-in.
	signedIn, err := store.UpsertGoogleUser(ctx, "usr_oidc_newstarter", "new.starter@example.com", "New Starter", "oidc_sha256_newstarter", "")
	if err != nil {
		t.Fatal(err)
	}
	if signedIn.ID != created.ID {
		t.Fatalf("first sign-in user id = %q, want the provisioned %q", signedIn.ID, created.ID)
	}
}

// TestSCIMCreateAdoptsAUserWhoSignedInBeforeSCIM covers turning SCIM on for
// a server that people already use: the identity provider links to them
// instead of creating a duplicate, so their documents stay theirs.
func TestSCIMCreateAdoptsAUserWhoSignedInBeforeSCIM(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	existing, err := store.UpsertGoogleUser(ctx, "usr_existing", "person@example.com", "Person", "oidc_sha256_person", "")
	if err != nil {
		t.Fatal(err)
	}

	listed, total, err := store.SCIMListUsers(ctx, repo.SCIMUserFilter{UserName: "PERSON@example.com"}, 0, 10)
	if err != nil || total != 1 || len(listed) != 1 || listed[0].ID != existing.ID {
		t.Fatalf("filter userName = %+v, %d, %v; want the existing user", listed, total, err)
	}

	adopted, err := store.SCIMCreateUser(ctx, scimInput("person@example.com"))
	if err != nil || adopted.ID != existing.ID {
		t.Fatalf("create = %+v, %v; want the existing user %q", adopted, err, existing.ID)
	}
	if _, err := store.SCIMCreateUser(ctx, scimInput("person@example.com")); !errors.Is(err, repo.ErrConflict) {
		t.Fatalf("second create = %v, want repo.ErrConflict", err)
	}
	p, err := store.UpsertGoogleUser(ctx, "usr_other_id", "person@example.com", "Person", "oidc_sha256_person", "")
	if err != nil || p.ID != existing.ID {
		t.Fatalf("sign-in after adoption = %+v, %v", p, err)
	}
}

// TestSCIMDeactivationRevokesAccess checks every way a user authenticates.
// Reactivation restores access, because nothing was deleted.
func TestSCIMDeactivationRevokesAccess(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	user, err := store.UpsertGoogleUser(ctx, "usr_leaver", "leaver@example.com", "Leaver", "oidc_sha256_leaver", "")
	if err != nil {
		t.Fatal(err)
	}
	token := "cli_token_of_the_leaver"
	if _, err := store.CreateCLICredential(ctx, user.ID, "laptop", auth.HashToken(token)); err != nil {
		t.Fatal(err)
	}

	in := scimInput("leaver@example.com")
	in.Active = false
	deactivated, err := store.SCIMReplaceUser(ctx, user.ID, in)
	if err != nil || deactivated.Active {
		t.Fatalf("deactivate = %+v, %v", deactivated, err)
	}

	if _, err := store.UpsertGoogleUser(ctx, "usr_leaver", "leaver@example.com", "Leaver", "oidc_sha256_leaver", ""); !errors.Is(err, repo.ErrUserDeactivated) {
		t.Fatalf("sign-in = %v, want repo.ErrUserDeactivated", err)
	}
	if _, err := store.ResolveActiveUser(ctx, user.ID); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("session or MCP token = %v, want repo.ErrNotFound", err)
	}
	if _, err := store.ResolveBearerToken(ctx, auth.HashToken(token)); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("CLI credential = %v, want repo.ErrNotFound", err)
	}
	if found, err := store.SearchUsersByEmail(ctx, "leaver"); err != nil || len(found) != 0 {
		t.Fatalf("search = %+v, %v; want nobody", found, err)
	}
	if _, err := store.UserByEmail(ctx, "leaver@example.com"); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("share by email = %v, want repo.ErrNotFound", err)
	}
	// Notifications and the names on documents still resolve the user.
	if p, err := store.ResolveUser(ctx, user.ID); err != nil || p.Name != "New Starter" {
		t.Fatalf("ResolveUser = %+v, %v", p, err)
	}

	in.Active = true
	if _, err := store.SCIMReplaceUser(ctx, user.ID, in); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ResolveActiveUser(ctx, user.ID); err != nil {
		t.Fatalf("session after reactivation = %v", err)
	}
	if _, err := store.ResolveBearerToken(ctx, auth.HashToken(token)); err != nil {
		t.Fatalf("CLI credential after reactivation = %v", err)
	}
}

func TestSCIMDeleteHidesTheUserAndACreateAdoptsThemAgain(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	created, err := store.SCIMCreateUser(ctx, scimInput("rehire@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SCIMDeleteUser(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SCIMGetUser(ctx, created.ID); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("get after delete = %v, want repo.ErrNotFound", err)
	}
	if err := store.SCIMDeleteUser(ctx, created.ID); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("second delete = %v, want repo.ErrNotFound", err)
	}
	if _, err := store.ResolveActiveUser(ctx, created.ID); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("session after delete = %v, want repo.ErrNotFound", err)
	}

	again, err := store.SCIMCreateUser(ctx, scimInput("rehire@example.com"))
	if err != nil || again.ID != created.ID || !again.Active {
		t.Fatalf("create after delete = %+v, %v; want %q, active", again, err, created.ID)
	}
}

func TestSCIMListUsersFiltersAndPages(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	for _, email := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		if _, err := store.SCIMCreateUser(ctx, scimInput(email)); err != nil {
			t.Fatal(err)
		}
	}

	page, total, err := store.SCIMListUsers(ctx, repo.SCIMUserFilter{}, 1, 1)
	if err != nil || total != 3 || len(page) != 1 || page[0].Email != "b@example.com" {
		t.Fatalf("second page = %+v, %d, %v", page, total, err)
	}
	page, total, err = store.SCIMListUsers(ctx, repo.SCIMUserFilter{}, 10, 5)
	if err != nil || total != 3 || len(page) != 0 {
		t.Fatalf("page past the end = %+v, %d, %v; want no users of 3", page, total, err)
	}
	page, total, err = store.SCIMListUsers(ctx, repo.SCIMUserFilter{ExternalID: "ext-c@example.com"}, 0, 5)
	if err != nil || total != 1 || page[0].Email != "c@example.com" {
		t.Fatalf("filter externalId = %+v, %d, %v", page, total, err)
	}
	page, total, err = store.SCIMListUsers(ctx, repo.SCIMUserFilter{Email: "nobody@example.com"}, 0, 5)
	if err != nil || total != 0 || len(page) != 0 {
		t.Fatalf("filter unknown email = %+v, %d, %v", page, total, err)
	}
}

func TestSCIMReplaceRejectsTheEmailOfAnotherUser(t *testing.T) {
	ctx := context.Background()
	store := newStore(t)
	first, err := store.SCIMCreateUser(ctx, scimInput("first@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SCIMCreateUser(ctx, scimInput("second@example.com")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SCIMReplaceUser(ctx, first.ID, scimInput("second@example.com")); !errors.Is(err, repo.ErrConflict) {
		t.Fatalf("replace with the email of another user = %v, want repo.ErrConflict", err)
	}
	if _, err := store.SCIMReplaceUser(ctx, "usr_missing", scimInput("third@example.com")); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("replace a missing user = %v, want repo.ErrNotFound", err)
	}
}
