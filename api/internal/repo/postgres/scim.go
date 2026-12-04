package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	dbsqlc "github.com/razorpay/slashdocs/api/internal/db/sqlc"
	"github.com/razorpay/slashdocs/api/internal/repo"
)

func (s *Store) SCIMGetUser(ctx context.Context, id string) (repo.SCIMUser, error) {
	u, err := s.q.SCIMGetUser(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return repo.SCIMUser{}, repo.ErrNotFound
	}
	if err != nil {
		return repo.SCIMUser{}, err
	}
	return scimUser(dbsqlc.SCIMListUsersRow{
		ID: u.ID, Email: u.Email, Name: u.Name, ScimUserName: u.ScimUserName, ScimExternalID: u.ScimExternalID,
		ScimGivenName: u.ScimGivenName, ScimFamilyName: u.ScimFamilyName, DeactivatedAt: u.DeactivatedAt,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	}), nil
}

func (s *Store) SCIMListUsers(ctx context.Context, filter repo.SCIMUserFilter, offset, limit int) ([]repo.SCIMUser, int, error) {
	rows, err := s.q.SCIMListUsers(ctx, dbsqlc.SCIMListUsersParams{
		ID:         optionalText(filter.ID),
		UserName:   optionalText(filter.UserName),
		ExternalID: optionalText(filter.ExternalID),
		Email:      optionalText(filter.Email),
		RowOffset:  int32(offset), //nolint:gosec // the handler bounds offset and limit.
		RowLimit:   int32(limit),  //nolint:gosec // the handler bounds offset and limit.
	})
	if err != nil {
		return nil, 0, err
	}
	out := make([]repo.SCIMUser, 0, len(rows))
	total := 0
	for _, r := range rows {
		out = append(out, scimUser(r))
		total = int(r.Total)
	}
	if len(rows) == 0 && offset > 0 {
		// The page is past the end. Count the matches without it, so the
		// identity provider still learns the total.
		_, total, err = s.SCIMListUsers(ctx, filter, 0, 1)
		if err != nil {
			return nil, 0, err
		}
	}
	return out, total, nil
}

func (s *Store) SCIMCreateUser(ctx context.Context, in repo.SCIMUserInput) (repo.SCIMUser, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return repo.SCIMUser{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	matches, err := q.SCIMFindUserForCreate(ctx, dbsqlc.SCIMFindUserForCreateParams{Email: in.Email, UserName: in.UserName})
	if err != nil {
		return repo.SCIMUser{}, err
	}
	var id string
	switch {
	case len(matches) > 1:
		// The email and the userName belong to different users.
		return repo.SCIMUser{}, repo.ErrConflict
	case len(matches) == 1:
		m := matches[0]
		if m.ScimProvisionedAt.Valid && !m.ScimDeletedAt.Valid {
			return repo.SCIMUser{}, repo.ErrConflict
		}
		// A user who signed in before SCIM was set up, a placeholder, or a
		// user whom SCIM deleted: adopt them, so their documents stay theirs.
		id = m.ID
		if _, err := q.SCIMUpdateUser(ctx, scimUpdateParams(id, in)); err != nil {
			return repo.SCIMUser{}, scimWriteError(err)
		}
	default:
		id = newID("usr")
		err := q.SCIMInsertUser(ctx, dbsqlc.SCIMInsertUserParams{
			ID: id, Email: in.Email, Name: in.Name, UserName: optionalText(in.UserName), ExternalID: optionalText(in.ExternalID),
			GivenName: in.GivenName, FamilyName: in.FamilyName, Active: in.Active,
		})
		if err != nil {
			return repo.SCIMUser{}, scimWriteError(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return repo.SCIMUser{}, scimWriteError(err)
	}
	return s.SCIMGetUser(ctx, id)
}

func (s *Store) SCIMReplaceUser(ctx context.Context, id string, in repo.SCIMUserInput) (repo.SCIMUser, error) {
	if _, err := s.SCIMGetUser(ctx, id); err != nil {
		return repo.SCIMUser{}, err
	}
	n, err := s.q.SCIMUpdateUser(ctx, scimUpdateParams(id, in))
	if err != nil {
		return repo.SCIMUser{}, scimWriteError(err)
	}
	if n == 0 {
		return repo.SCIMUser{}, repo.ErrNotFound
	}
	return s.SCIMGetUser(ctx, id)
}

func (s *Store) SCIMDeleteUser(ctx context.Context, id string) error {
	n, err := s.q.SCIMDeleteUser(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return repo.ErrNotFound
	}
	return nil
}

func scimUpdateParams(id string, in repo.SCIMUserInput) dbsqlc.SCIMUpdateUserParams {
	return dbsqlc.SCIMUpdateUserParams{
		ID: id, Email: in.Email, Name: in.Name, UserName: optionalText(in.UserName), ExternalID: optionalText(in.ExternalID),
		GivenName: in.GivenName, FamilyName: in.FamilyName, Active: in.Active,
	}
}

// scimWriteError reports a write that gives a user the email or the userName
// of another user as repo.ErrConflict.
func scimWriteError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" &&
		(pgErr.ConstraintName == "users_email_key" || pgErr.ConstraintName == "idx_users_scim_user_name") {
		return repo.ErrConflict
	}
	return err
}

func scimUser(r dbsqlc.SCIMListUsersRow) repo.SCIMUser {
	userName := r.Email
	if r.ScimUserName.Valid {
		userName = r.ScimUserName.String
	}
	return repo.SCIMUser{
		ID:         r.ID,
		UserName:   userName,
		ExternalID: r.ScimExternalID.String,
		Email:      r.Email,
		Name:       r.Name,
		GivenName:  r.ScimGivenName,
		FamilyName: r.ScimFamilyName,
		Active:     !r.DeactivatedAt.Valid,
		CreatedAt:  r.CreatedAt.Time,
		UpdatedAt:  r.UpdatedAt.Time,
	}
}

func optionalText(v string) pgtype.Text {
	return pgtype.Text{String: v, Valid: v != ""}
}
