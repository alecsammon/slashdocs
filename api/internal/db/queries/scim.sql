-- SCIM 2.0 user provisioning. Every human user is a SCIM resource, keyed by
-- users.id, until SCIM deletes it. A user who signed in before SCIM was set up
-- is found by userName (their email), so the identity provider can link to
-- them instead of creating a duplicate.

-- name: SCIMGetUser :one
SELECT id, email, name, scim_user_name, scim_external_id, scim_given_name, scim_family_name,
       deactivated_at, created_at, updated_at
FROM users
WHERE id = $1 AND scim_deleted_at IS NULL;

-- name: SCIMListUsers :many
SELECT id, email, name, scim_user_name, scim_external_id, scim_given_name, scim_family_name,
       deactivated_at, created_at, updated_at,
       count(*) OVER () AS total
FROM users
WHERE scim_deleted_at IS NULL
  AND (sqlc.narg(user_name)::text IS NULL OR lower(coalesce(scim_user_name, email)) = lower(sqlc.narg(user_name)::text))
  AND (sqlc.narg(external_id)::text IS NULL OR scim_external_id = sqlc.narg(external_id)::text)
  AND (sqlc.narg(email)::text IS NULL OR lower(email) = lower(sqlc.narg(email)::text))
  AND (sqlc.narg(id)::text IS NULL OR id = sqlc.narg(id)::text)
ORDER BY created_at, id
LIMIT sqlc.arg(row_limit) OFFSET sqlc.arg(row_offset);

-- name: SCIMFindUserForCreate :many
-- The users that a SCIM create may adopt or collide with: those with the
-- userName or the email of the new user.
SELECT id, scim_provisioned_at, scim_deleted_at
FROM users
WHERE lower(email) = lower(@email::text)
   OR lower(coalesce(scim_user_name, email)) = lower(@user_name::text)
ORDER BY id
FOR UPDATE;

-- name: SCIMInsertUser :exec
INSERT INTO users(id, email, name, scim_user_name, scim_external_id, scim_given_name, scim_family_name,
                  scim_provisioned_at, deactivated_at)
VALUES (@id, @email, @name, @user_name, sqlc.narg(external_id), @given_name, @family_name,
        now(), CASE WHEN @active::bool THEN NULL ELSE now() END);

-- name: SCIMUpdateUser :execrows
-- Writes every SCIM attribute of the user and links it to SCIM. A user who
-- stays deactivated keeps the time they were deactivated.
UPDATE users
SET email = @email,
    name = @name,
    scim_user_name = @user_name,
    scim_external_id = sqlc.narg(external_id),
    scim_given_name = @given_name,
    scim_family_name = @family_name,
    scim_provisioned_at = coalesce(scim_provisioned_at, now()),
    scim_deleted_at = NULL,
    deactivated_at = CASE WHEN @active::bool THEN NULL ELSE coalesce(deactivated_at, now()) END,
    updated_at = now()
WHERE id = @id;

-- name: SCIMDeleteUser :execrows
-- SCIM delete deactivates the user and hides them from SCIM. Their documents,
-- grants and comments stay. A later create with their email adopts them again.
UPDATE users
SET scim_deleted_at = now(),
    deactivated_at = coalesce(deactivated_at, now()),
    updated_at = now()
WHERE id = $1 AND scim_deleted_at IS NULL;
