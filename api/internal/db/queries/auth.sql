-- name: ResolveCLIToken :one
SELECT 'user'::text AS principal_type, u.id, u.email, u.name, u.picture_url
FROM cli_credentials c JOIN users u ON u.id=c.user_id
WHERE c.token_hash=$1 AND c.revoked_at IS NULL AND u.deactivated_at IS NULL;

-- name: TouchCLIToken :exec
UPDATE cli_credentials SET last_used_at=now() WHERE token_hash=$1;

-- name: ResolveServiceAccountToken :one
-- nosemgrep: detected-google-gcm-service-account - slashdocs-native principal type/table, not a Google credential.
SELECT 'service_account'::text AS principal_type, sa.id, ''::text AS email, sa.name, ''::text AS picture_url -- nosemgrep: detected-google-gcm-service-account - slashdocs-native principal type/table, not a Google credential.
-- nosemgrep: detected-google-gcm-service-account - slashdocs-native principal type/table, not a Google credential.
FROM service_account_keys k JOIN service_accounts sa ON sa.id=k.service_account_id -- nosemgrep: detected-google-gcm-service-account - slashdocs-native principal type/table, not a Google credential.
WHERE k.token_hash=$1 AND k.revoked_at IS NULL AND sa.disabled_at IS NULL;

-- name: TouchServiceAccountToken :exec
-- nosemgrep: detected-google-gcm-service-account - slashdocs-native principal type/table, not a Google credential.
UPDATE service_account_keys SET last_used_at=now() WHERE token_hash=$1; -- nosemgrep: detected-google-gcm-service-account - slashdocs-native principal type/table, not a Google credential.

-- name: UpsertGoogleUser :exec
-- A first sign-in claims a placeholder or SCIM-provisioned user by email. The
-- identity provider may spell the email with other capitals than SCIM did.
WITH updated AS (
  UPDATE users
  SET email=$2, name=$3, google_sub=$4, picture_url=$5, updated_at=now()
  WHERE google_sub=$4 OR (lower(email)=lower($2) AND google_sub IS NULL)
  RETURNING id
)
INSERT INTO users(id,email,name,google_sub,picture_url)
SELECT $1,$2,$3,$4,$5
WHERE NOT EXISTS (SELECT 1 FROM updated);

-- name: GetGoogleSubByEmail :one
SELECT google_sub FROM users WHERE email=$1;

-- name: RelinkUserIdentity :execrows
UPDATE users SET google_sub = @to_sub
WHERE users.google_sub = @from_sub AND NOT EXISTS (SELECT 1 FROM users taken WHERE taken.google_sub = @to_sub);

-- name: GetSignedInUserByEmail :one
-- A user who signed in, or whom SCIM provisioned and has not deactivated.
SELECT id,email,name,picture_url FROM users
WHERE lower(email)=lower($1)
  AND (google_sub IS NOT NULL OR scim_provisioned_at IS NOT NULL)
  AND deactivated_at IS NULL
ORDER BY google_sub IS NULL, id
LIMIT 1;

-- name: SearchUsersByEmail :many
-- The predicate on google_sub, scim_provisioned_at and deactivated_at matches
-- the partial trigram indexes idx_users_email_trgm and idx_users_name_trgm.
SELECT id,email,name,picture_url
FROM users
WHERE (google_sub IS NOT NULL OR scim_provisioned_at IS NOT NULL) AND deactivated_at IS NULL
  AND (
    lower(email) LIKE '%' || lower($1) || '%'
    OR lower(name) LIKE '%' || lower($1) || '%'
  )
ORDER BY
  CASE
    WHEN lower(email) = lower($1) THEN 0
    WHEN lower(name) = lower($1) THEN 1
    WHEN lower(email) LIKE lower($1) || '%' THEN 2
    WHEN lower(name) LIKE lower($1) || '%' THEN 3
    ELSE 4
  END,
  name,
  email
LIMIT 8;

-- name: SearchContacts :many
-- Public servers: a partial query matches only the caller's contacts, which
-- are the people the caller shares with and the people who share with the
-- caller. Other users match only by their exact email, as when sharing. The
-- query starts from the contacts, so its cost does not grow with all users.
SELECT id,email,name,picture_url
FROM users
WHERE (google_sub IS NOT NULL OR scim_provisioned_at IS NOT NULL) AND deactivated_at IS NULL
  AND (
    lower(email) LIKE '%' || lower(@query) || '%'
    OR lower(name) LIKE '%' || lower(@query) || '%'
  )
  AND id IN (
    SELECT sent.principal_id FROM resource_grants sent
    WHERE sent.revoked_at IS NULL AND sent.principal_type = 'user'
      AND sent.granted_by_type = @caller_type AND sent.granted_by_user_id = @caller_id
    UNION ALL
    SELECT received.granted_by_user_id FROM resource_grants received
    WHERE received.revoked_at IS NULL AND received.granted_by_type = 'user'
      AND received.principal_type = @caller_type AND received.principal_id = @caller_id
    UNION ALL
    SELECT @caller_id::text WHERE @caller_type = 'user'
    UNION ALL
    SELECT exact.id FROM users exact WHERE exact.email = @query
  )
ORDER BY
  CASE
    WHEN lower(email) = lower(@query) THEN 0
    WHEN lower(name) = lower(@query) THEN 1
    WHEN lower(email) LIKE lower(@query) || '%' THEN 2
    WHEN lower(name) LIKE lower(@query) || '%' THEN 3
    ELSE 4
  END,
  name,
  email
LIMIT 8;

-- name: GetUserByGoogleSub :one
SELECT id,email,name,picture_url,deactivated_at FROM users WHERE google_sub=$1;

-- name: IsSignInDeactivated :one
-- Whether the user that a sign-in would update or claim is deactivated. Then
-- the sign-in writes nothing.
SELECT EXISTS(
  SELECT 1 FROM users
  WHERE deactivated_at IS NOT NULL
    AND (google_sub = sqlc.arg(google_sub) OR (lower(email) = lower(sqlc.arg(email)::text) AND google_sub IS NULL))
)::bool;

-- name: GetActiveUserByID :one
-- The user of a session, MCP access token or CLI credential. A user whom SCIM
-- deactivated no longer authenticates.
SELECT id, email, name, picture_url FROM users WHERE id = $1 AND deactivated_at IS NULL;

-- name: UpsertUser :exec
INSERT INTO users(id,email,name) VALUES($1,$2,$3) ON CONFLICT(id) DO UPDATE SET email=EXCLUDED.email, name=EXCLUDED.name;

-- name: GetUserIDByEmail :one
SELECT id FROM users WHERE email=$1;

-- name: InsertPlaceholderUser :exec
INSERT INTO users(id,email,name) VALUES($1,$2,'');

-- name: GetUserByID :one
SELECT id, email, name, picture_url FROM users WHERE id = $1;

-- name: UserExists :one
SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)::bool;
