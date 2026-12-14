package files

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type Role string

const (
	RoleSuperAdmin Role = "super_admin"
	RoleAdmin      Role = "admin"
	RoleUser       Role = "user"
)

func (r Role) IsAdmin() bool {
	return r == RoleSuperAdmin || r == RoleAdmin
}

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Name         string    `json:"name,omitempty"`
	Role         Role      `json:"role"`
	TokenVersion int       `json:"-"`
	Active       bool      `json:"active"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	CreatedBy    string    `json:"created_by,omitempty"`
}

type CreateUserInput struct {
	Email     string
	Name      string
	Role      Role
	CreatedBy string
}

type UpdateUserInput struct {
	Name   *string
	Role   *Role
	Active *bool
}

const userColumns = `id::text, email, name, role, token_version, active, created_at, updated_at, created_by`

func scanUser(row pgx.Row) (User, error) {
	var u User
	var role string
	err := row.Scan(&u.ID, &u.Email, &u.Name, &role, &u.TokenVersion, &u.Active, &u.CreatedAt, &u.UpdatedAt, &u.CreatedBy)
	if err != nil {
		return User{}, notFound(err)
	}
	u.Role = Role(role)
	u.CreatedAt = u.CreatedAt.UTC()
	u.UpdatedAt = u.UpdatedAt.UTC()
	return u, nil
}

func normalizeUserEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || strings.ContainsAny(email, " \t\r\n") || !strings.Contains(domain, ".") || strings.Contains(domain, "@") {
		return "", fmt.Errorf("%w: %q is not a valid email address", ErrInvalid, raw)
	}
	return email, nil
}

// EnsureSuperAdmin bootstraps or verifies the configured super_admin user.
func (s *Service) EnsureSuperAdmin(ctx context.Context, rawEmail string) (User, error) {
	email, err := normalizeUserEmail(rawEmail)
	if err != nil {
		return User{}, err
	}
	now := s.nowUTC()
	var u User
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		existing, err := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE lower(email) = $1 FOR UPDATE`, email))
		if err == nil {
			if existing.Role != RoleSuperAdmin || !existing.Active || existing.Email != email {
				u, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET email = $2, role = 'super_admin', active = true, updated_at = $3
					WHERE id = $1 RETURNING `+userColumns, existing.ID, email, now))
				return err
			}
			u = existing
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		id := uuid.NewString()
		u, err = scanUser(tx.QueryRow(ctx, `INSERT INTO users (id, email, name, role, token_version, active, created_at, updated_at, created_by)
			VALUES ($1, $2, '', 'super_admin', 1, true, $3, $3, 'bootstrap') RETURNING `+userColumns, id, email, now))
		return err
	})
	return u, err
}

// CreateUser adds a new user (role "user" or "admin"). Super admins are only
// bootstrapped from configuration.
func (s *Service) CreateUser(ctx context.Context, in CreateUserInput) (User, error) {
	email, err := normalizeUserEmail(in.Email)
	if err != nil {
		return User{}, err
	}
	role := in.Role
	if role == "" {
		role = RoleUser
	}
	if role != RoleUser && role != RoleAdmin {
		return User{}, fmt.Errorf("%w: role must be %q or %q", ErrInvalid, RoleUser, RoleAdmin)
	}
	name := strings.TrimSpace(in.Name)
	if len(name) > 120 {
		return User{}, fmt.Errorf("%w: name must be at most 120 characters", ErrInvalid)
	}
	now := s.nowUTC()
	id := uuid.NewString()
	u, err := scanUser(s.db.QueryRow(ctx, `INSERT INTO users (id, email, name, role, token_version, active, created_at, updated_at, created_by)
		VALUES ($1, $2, $3, $4, 1, true, $5, $5, $6) RETURNING `+userColumns,
		id, email, name, string(role), now, strings.TrimSpace(in.CreatedBy)))
	if err != nil {
		if isUniqueViolation(err) {
			return User{}, fmt.Errorf("%w: %s", ErrUserExists, email)
		}
		return User{}, err
	}
	return u, nil
}

func (s *Service) GetUser(ctx context.Context, id string) (User, error) {
	if _, err := uuid.Parse(id); err != nil {
		return User{}, fmt.Errorf("%w: user ID must be a UUID", ErrNotFound)
	}
	return scanUser(s.db.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id))
}

func (s *Service) GetUserByEmail(ctx context.Context, rawEmail string) (User, error) {
	email := strings.ToLower(strings.TrimSpace(rawEmail))
	if email == "" {
		return User{}, fmt.Errorf("%w: user", ErrNotFound)
	}
	return scanUser(s.db.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE lower(email) = $1`, email))
}

// ResolveUser finds a user by UUID or email address.
func (s *Service) ResolveUser(ctx context.Context, ref string) (User, error) {
	ref = strings.TrimSpace(ref)
	if _, err := uuid.Parse(ref); err == nil {
		return s.GetUser(ctx, ref)
	}
	return s.GetUserByEmail(ctx, ref)
}

func (s *Service) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.Query(ctx, `SELECT `+userColumns+` FROM users ORDER BY
		CASE role WHEN 'super_admin' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Service) UpdateUser(ctx context.Context, id string, in UpdateUserInput) (User, error) {
	if _, err := uuid.Parse(id); err != nil {
		return User{}, fmt.Errorf("%w: user ID must be a UUID", ErrNotFound)
	}
	if in.Role != nil && *in.Role != RoleUser && *in.Role != RoleAdmin {
		return User{}, fmt.Errorf("%w: role must be %q or %q", ErrInvalid, RoleUser, RoleAdmin)
	}
	if in.Name != nil && len(strings.TrimSpace(*in.Name)) > 120 {
		return User{}, fmt.Errorf("%w: name must be at most 120 characters", ErrInvalid)
	}
	now := s.nowUTC()
	var updated User
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		cur, err := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if cur.Role == RoleSuperAdmin {
			if (in.Role != nil && *in.Role != RoleSuperAdmin) || (in.Active != nil && !*in.Active) {
				return fmt.Errorf("%w: super_admin cannot be demoted or deactivated", ErrForbidden)
			}
		}
		name := cur.Name
		if in.Name != nil {
			name = strings.TrimSpace(*in.Name)
		}
		role := cur.Role
		if in.Role != nil && cur.Role != RoleSuperAdmin {
			role = *in.Role
		}
		active := cur.Active
		if in.Active != nil {
			active = *in.Active
		}
		updated, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET name = $2, role = $3, active = $4, updated_at = $5
			WHERE id = $1 RETURNING `+userColumns, id, name, string(role), active, now))
		return err
	})
	return updated, err
}

// RotateUserToken increments a user's token_version, immediately revoking all
// previously issued user secrets and OAuth tokens for that user.
func (s *Service) RotateUserToken(ctx context.Context, id string) (User, error) {
	if _, err := uuid.Parse(id); err != nil {
		return User{}, fmt.Errorf("%w: user ID must be a UUID", ErrNotFound)
	}
	now := s.nowUTC()
	var updated User
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		cur, err := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if !cur.Active {
			return fmt.Errorf("%w: cannot issue token for inactive user", ErrForbidden)
		}
		updated, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET token_version = token_version + 1, updated_at = $2
			WHERE id = $1 RETURNING `+userColumns, id, now))
		return err
	})
	return updated, err
}

func (s *Service) DeleteUser(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return fmt.Errorf("%w: user ID must be a UUID", ErrNotFound)
	}
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		cur, err := scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if cur.Role == RoleSuperAdmin {
			return fmt.Errorf("%w: super_admin cannot be deleted", ErrForbidden)
		}
		_, err = tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
		return err
	})
}

// NamespaceAccessibleBy reports whether ownerUserID is allowed to upload into
// an existing namespace (i.e. it contains at least one file/link owned by them
// and none owned by another user or root).
func (s *Service) NamespaceAccessibleBy(ctx context.Context, namespace, ownerUserID string) (bool, error) {
	if namespace == "" || ownerUserID == "" {
		return true, nil
	}
	raw := strings.TrimPrefix(namespace, s.baseURL+"/")
	raw, _, _ = strings.Cut(raw, "/")
	parsed, err := uuid.Parse(raw)
	if err != nil {
		return false, nil
	}
	ns := parsed.String()
	var otherExists bool
	err = s.db.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM files WHERE namespace = $1 AND (owner_user_id IS NULL OR owner_user_id <> $2::uuid)
		UNION ALL
		SELECT 1 FROM upload_links WHERE namespace = $1 AND (owner_user_id IS NULL OR owner_user_id <> $2::uuid)
	)`, ns, ownerUserID).Scan(&otherExists)
	if err != nil {
		return false, err
	}
	return !otherExists, nil
}

// CheckContentWrite enforces that only a super_admin principal (root included)
// may change the content of a file owned by a super_admin.
func (s *Service) CheckContentWrite(ctx context.Context, f File, actorIsSuperAdmin bool) error {
	if actorIsSuperAdmin || f.OwnerUserID == "" {
		return nil
	}
	u, err := s.GetUser(ctx, f.OwnerUserID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if u.Role == RoleSuperAdmin {
		return fmt.Errorf("%w: only a super_admin can change the content of a super_admin's file", ErrForbidden)
	}
	return nil
}

func (s *Service) isSuperAdminActor(ctx context.Context, actorUserID string) (bool, error) {
	if actorUserID == "" {
		return true, nil
	}
	u, err := s.GetUser(ctx, actorUserID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return u.Active && u.Role == RoleSuperAdmin, nil
}
