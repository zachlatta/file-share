package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/zachlatta/file-share/internal/auth"
	"github.com/zachlatta/file-share/internal/files"
)

type CreateUserInput struct {
	Email string `json:"email" jsonschema:"Email address of the new user."`
	Name  string `json:"name,omitempty" jsonschema:"Optional display name."`
	Role  string `json:"role,omitempty" jsonschema:"Role: 'user' (default) or 'admin' (super_admin only)."`
}

type UpdateUserInput struct {
	User   string  `json:"user" jsonschema:"User ID (UUID) or email address."`
	Name   *string `json:"name,omitempty" jsonschema:"New display name."`
	Role   *string `json:"role,omitempty" jsonschema:"New role: 'user' or 'admin' (super_admin only)."`
	Active *bool   `json:"active,omitempty" jsonschema:"Set false to disable the user and revoke their tokens, or true to re-enable."`
}

type UserRefInput struct {
	User string `json:"user" jsonschema:"User ID (UUID) or email address."`
}

type DeleteUserInput struct {
	User    string `json:"user" jsonschema:"User ID (UUID) or email address."`
	Confirm bool   `json:"confirm" jsonschema:"Must be true. Deleting a user immediately revokes their tokens; their uploaded files remain."`
}

type usersListOutput struct {
	Users []files.User `json:"users"`
}

const userTokenRevealTTL = 10 * time.Minute

type userTokenOutput struct {
	User        files.User `json:"user"`
	TokenURL    string     `json:"token_url"`
	ExpiresAt   time.Time  `json:"expires_at"`
	SingleUse   bool       `json:"single_use"`
	SaveCommand string     `json:"save_command"`
}

type userOutput struct {
	User files.User `json:"user"`
}

func principal(ctx context.Context) auth.Principal {
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		return p
	}
	return auth.Principal{IsRoot: true, Role: string(files.RoleSuperAdmin)}
}

func (s *server) registerUserTools(srv *mcp.Server, readOnly, additive, updating, destructive *mcp.ToolAnnotations) {
	add(srv, "list_users", "List all users on this multi-user instance (admin or super_admin only).", readOnly, s.listUsers)
	add(srv, "create_user", "Add a user to this multi-user instance and return a single-use token_url (valid 10 minutes) and save_command so the user secret never enters MCP transcripts. Admins can add regular users; only super_admin can add admins.", additive, s.createUser)
	add(srv, "update_user", "Update a user's name, role, or active status. Disabling a user revokes their tokens immediately. Admins can update regular users; only super_admin can change roles or update admins.", updating, s.updateUser)
	add(srv, "rotate_user_token", "Revoke an active user's previous token and OAuth sessions and return a single-use token_url (valid 10 minutes) and save_command to fetch the new secret without exposing it in MCP transcripts.", updating, s.rotateUserToken)
	add(srv, "delete_user", "Delete a user (requires confirm=true). Their tokens stop working immediately; existing files remain. Admins can delete regular users; only super_admin can delete admins.", destructive, s.deleteUser)
}

func (s *server) requireUserManagement(ctx context.Context) (auth.Principal, error) {
	if s.auth == nil || s.auth.SingleUserMode() {
		return auth.Principal{}, errors.New("instance is in single-user mode; user management is disabled")
	}
	p := principal(ctx)
	if !p.IsAdmin() {
		return auth.Principal{}, fmt.Errorf("%w: admin or super_admin role is required", files.ErrForbidden)
	}
	return p, nil
}

func (s *server) listUsers(ctx context.Context, _ Empty) (usersListOutput, error) {
	if _, err := s.requireUserManagement(ctx); err != nil {
		return usersListOutput{}, err
	}
	users, err := s.files.ListUsers(ctx)
	if users == nil {
		users = []files.User{}
	}
	return usersListOutput{Users: users}, err
}

func (s *server) createUser(ctx context.Context, in CreateUserInput) (userTokenOutput, error) {
	p, err := s.requireUserManagement(ctx)
	if err != nil {
		return userTokenOutput{}, err
	}
	role := files.Role(strings.TrimSpace(in.Role))
	if role == "" {
		role = files.RoleUser
	}
	if role == files.RoleAdmin && !p.IsSuperAdmin() {
		return userTokenOutput{}, fmt.Errorf("%w: only super_admin can create admin users", files.ErrForbidden)
	}
	createdBy := p.Email
	if createdBy == "" {
		createdBy = client(ctx)
	}
	u, err := s.files.CreateUser(ctx, files.CreateUserInput{
		Email: in.Email, Name: in.Name, Role: role, CreatedBy: createdBy,
	})
	if err != nil {
		return userTokenOutput{}, err
	}
	return s.mintUserTokenReveal(u)
}

func (s *server) mintUserTokenReveal(u files.User) (userTokenOutput, error) {
	reveal, err := s.auth.SignUserTokenReveal(u.ID, u.TokenVersion, userTokenRevealTTL)
	if err != nil {
		return userTokenOutput{}, err
	}
	tokenURL := s.files.BaseURL() + "/api/user-token/" + reveal
	return userTokenOutput{
		User:        u,
		TokenURL:    tokenURL,
		ExpiresAt:   time.Now().UTC().Add(userTokenRevealTTL).Truncate(time.Second),
		SingleUse:   true,
		SaveCommand: fmt.Sprintf("umask 077; curl -sS --fail-with-body --create-dirs -o ~/.config/file-share/token '%s'", tokenURL),
	}, nil
}

func (s *server) updateUser(ctx context.Context, in UpdateUserInput) (userOutput, error) {
	p, err := s.requireUserManagement(ctx)
	if err != nil {
		return userOutput{}, err
	}
	target, err := s.files.ResolveUser(ctx, in.User)
	if err != nil {
		return userOutput{}, err
	}
	if !p.IsSuperAdmin() {
		if target.Role != files.RoleUser {
			return userOutput{}, fmt.Errorf("%w: only super_admin can modify admin or super_admin users", files.ErrForbidden)
		}
		if in.Role != nil && files.Role(strings.TrimSpace(*in.Role)) != files.RoleUser {
			return userOutput{}, fmt.Errorf("%w: only super_admin can change user roles", files.ErrForbidden)
		}
	}
	var rolePtr *files.Role
	if in.Role != nil {
		rv := files.Role(strings.TrimSpace(*in.Role))
		rolePtr = &rv
	}
	updated, err := s.files.UpdateUser(ctx, target.ID, files.UpdateUserInput{
		Name: in.Name, Role: rolePtr, Active: in.Active,
	})
	return userOutput{User: updated}, err
}

func (s *server) rotateUserToken(ctx context.Context, in UserRefInput) (userTokenOutput, error) {
	p, err := s.requireUserManagement(ctx)
	if err != nil {
		return userTokenOutput{}, err
	}
	target, err := s.files.ResolveUser(ctx, in.User)
	if err != nil {
		return userTokenOutput{}, err
	}
	if !p.IsSuperAdmin() && target.Role != files.RoleUser && target.ID != p.UserID {
		return userTokenOutput{}, fmt.Errorf("%w: only super_admin can rotate tokens for other admins", files.ErrForbidden)
	}
	updated, err := s.files.RotateUserToken(ctx, target.ID)
	if err != nil {
		return userTokenOutput{}, err
	}
	return s.mintUserTokenReveal(updated)
}

func (s *server) deleteUser(ctx context.Context, in DeleteUserInput) (okOutput, error) {
	p, err := s.requireUserManagement(ctx)
	if err != nil {
		return okOutput{}, err
	}
	if !in.Confirm {
		return okOutput{}, errors.New("delete_user requires confirm=true")
	}
	target, err := s.files.ResolveUser(ctx, in.User)
	if err != nil {
		return okOutput{}, err
	}
	if !p.IsSuperAdmin() && target.Role != files.RoleUser {
		return okOutput{}, fmt.Errorf("%w: only super_admin can delete admin or super_admin users", files.ErrForbidden)
	}
	if err := s.files.DeleteUser(ctx, target.ID); err != nil {
		return okOutput{}, err
	}
	return okOutput{OK: true}, nil
}
