-- +goose Up
-- SCIM 2.0 provisioning. An identity provider creates users before they sign
-- in, so people can share with them, and deactivates users when they leave.
--
-- scim_provisioned_at marks a user that the identity provider manages. Such a
-- user is a real person even before their first sign-in (google_sub IS NULL),
-- so people search and share-by-email find them. Their first OIDC sign-in
-- claims the row by email, as it already does for a placeholder user.
--
-- deactivated_at marks a user that the identity provider deactivated or
-- deleted. They cannot sign in, their sessions, MCP tokens and CLI
-- credentials stop working, and search no longer finds them. Their documents,
-- grants and comments stay, so reactivation restores everything.
ALTER TABLE users
  ADD COLUMN scim_provisioned_at TIMESTAMPTZ,
  ADD COLUMN scim_deleted_at TIMESTAMPTZ,
  ADD COLUMN scim_external_id TEXT,
  ADD COLUMN scim_user_name TEXT,
  ADD COLUMN scim_given_name TEXT NOT NULL DEFAULT '',
  ADD COLUMN scim_family_name TEXT NOT NULL DEFAULT '',
  ADD COLUMN deactivated_at TIMESTAMPTZ,
  ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- SCIM matches userName case-insensitively, and a first sign-in claims a
-- provisioned row by email regardless of case.
CREATE INDEX idx_users_lower_email ON users (lower(email));
CREATE UNIQUE INDEX idx_users_scim_user_name ON users (lower(scim_user_name))
WHERE scim_user_name IS NOT NULL AND scim_deleted_at IS NULL;

-- People search covers signed-in and provisioned users who are active. The
-- partial trigram indexes follow the new predicate exactly, so the planner
-- can use them.
DROP INDEX IF EXISTS idx_users_email_trgm;
DROP INDEX IF EXISTS idx_users_name_trgm;

CREATE INDEX idx_users_email_trgm
ON users USING gin (lower(email) gin_trgm_ops)
WHERE (google_sub IS NOT NULL OR scim_provisioned_at IS NOT NULL) AND deactivated_at IS NULL;

CREATE INDEX idx_users_name_trgm
ON users USING gin (lower(name) gin_trgm_ops)
WHERE (google_sub IS NOT NULL OR scim_provisioned_at IS NOT NULL) AND deactivated_at IS NULL AND name <> '';

-- +goose Down
DROP INDEX IF EXISTS idx_users_email_trgm;
DROP INDEX IF EXISTS idx_users_name_trgm;

CREATE INDEX idx_users_email_trgm
ON users USING gin (lower(email) gin_trgm_ops)
WHERE google_sub IS NOT NULL;

CREATE INDEX idx_users_name_trgm
ON users USING gin (lower(name) gin_trgm_ops)
WHERE google_sub IS NOT NULL AND name <> '';

DROP INDEX IF EXISTS idx_users_scim_user_name;
DROP INDEX IF EXISTS idx_users_lower_email;

ALTER TABLE users
  DROP COLUMN updated_at,
  DROP COLUMN deactivated_at,
  DROP COLUMN scim_family_name,
  DROP COLUMN scim_given_name,
  DROP COLUMN scim_user_name,
  DROP COLUMN scim_external_id,
  DROP COLUMN scim_deleted_at,
  DROP COLUMN scim_provisioned_at;
