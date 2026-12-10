package files

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestUsersCRUDAndSuperAdmin(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// Bootstrap super admin.
	super, err := h.svc.EnsureSuperAdmin(ctx, " Zach@HackClub.com ")
	if err != nil {
		t.Fatal(err)
	}
	if super.Email != "zach@hackclub.com" || super.Role != RoleSuperAdmin || !super.Active || super.TokenVersion != 1 {
		t.Fatalf("super = %+v", super)
	}

	// Idempotent bootstrap preserves ID and token version.
	super2, err := h.svc.EnsureSuperAdmin(ctx, "zach@hackclub.com")
	if err != nil {
		t.Fatal(err)
	}
	if super2.ID != super.ID || super2.TokenVersion != 1 {
		t.Fatalf("idempotent super = %+v, want ID %s", super2, super.ID)
	}

	// Create a regular user and an admin.
	alice, err := h.svc.CreateUser(ctx, CreateUserInput{Email: "Alice@HackClub.com", Name: "Alice", Role: RoleUser, CreatedBy: super.Email})
	if err != nil {
		t.Fatal(err)
	}
	if alice.Email != "alice@hackclub.com" || alice.Role != RoleUser || !alice.Active || alice.TokenVersion != 1 {
		t.Fatalf("alice = %+v", alice)
	}

	bob, err := h.svc.CreateUser(ctx, CreateUserInput{Email: "bob@hackclub.com", Name: "Bob", Role: RoleAdmin, CreatedBy: super.Email})
	if err != nil {
		t.Fatal(err)
	}
	if bob.Role != RoleAdmin {
		t.Fatalf("bob = %+v", bob)
	}

	// Duplicate email (case-insensitive) fails with ErrUserExists.
	if _, err := h.svc.CreateUser(ctx, CreateUserInput{Email: "ALICE@hackclub.com", Role: RoleUser}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate email err = %v, want ErrUserExists", err)
	}

	// Creating super_admin directly fails with ErrInvalid.
	if _, err := h.svc.CreateUser(ctx, CreateUserInput{Email: "other@hackclub.com", Role: RoleSuperAdmin}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("create super_admin err = %v, want ErrInvalid", err)
	}

	// Invalid email fails with ErrInvalid.
	if _, err := h.svc.CreateUser(ctx, CreateUserInput{Email: "not-an-email", Role: RoleUser}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid email err = %v, want ErrInvalid", err)
	}

	// ListUsers returns all three.
	list, err := h.svc.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("len(list) = %d, want 3", len(list))
	}

	// ResolveUser works by ID and by email.
	byID, err := h.svc.ResolveUser(ctx, alice.ID)
	if err != nil || byID.ID != alice.ID {
		t.Fatalf("ResolveUser by ID: %+v %v", byID, err)
	}
	byEmail, err := h.svc.ResolveUser(ctx, "ALICE@hackclub.com")
	if err != nil || byEmail.ID != alice.ID {
		t.Fatalf("ResolveUser by email: %+v %v", byEmail, err)
	}

	// UpdateUser updates name, role, active.
	newName := "Alice Updated"
	newRole := RoleAdmin
	inactive := false
	updated, err := h.svc.UpdateUser(ctx, alice.ID, UpdateUserInput{Name: &newName, Role: &newRole, Active: &inactive})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != "Alice Updated" || updated.Role != RoleAdmin || updated.Active {
		t.Fatalf("updated = %+v", updated)
	}

	// Rotating token of inactive user fails.
	if _, err := h.svc.RotateUserToken(ctx, alice.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("rotate inactive err = %v, want ErrForbidden", err)
	}

	// Reactivate and rotate token bumps TokenVersion.
	active := true
	if _, err := h.svc.UpdateUser(ctx, alice.ID, UpdateUserInput{Active: &active}); err != nil {
		t.Fatal(err)
	}
	rotated, err := h.svc.RotateUserToken(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.TokenVersion != 2 {
		t.Fatalf("rotated.TokenVersion = %d, want 2", rotated.TokenVersion)
	}

	// Super admin cannot be demoted, deactivated, or deleted.
	demote := RoleAdmin
	if _, err := h.svc.UpdateUser(ctx, super.ID, UpdateUserInput{Role: &demote}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("demote super_admin err = %v, want ErrForbidden", err)
	}
	if _, err := h.svc.UpdateUser(ctx, super.ID, UpdateUserInput{Active: &inactive}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("deactivate super_admin err = %v, want ErrForbidden", err)
	}
	if err := h.svc.DeleteUser(ctx, super.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("delete super_admin err = %v, want ErrForbidden", err)
	}
	// Super admin CAN rotate their own token.
	superRotated, err := h.svc.RotateUserToken(ctx, super.ID)
	if err != nil || superRotated.TokenVersion != 2 {
		t.Fatalf("rotate super_admin: %+v %v", superRotated, err)
	}

	// Delete regular user succeeds.
	if err := h.svc.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.GetUser(ctx, alice.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get deleted user err = %v, want ErrNotFound", err)
	}
}

func TestUserFileOwnershipAndScoping(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	alice, err := h.svc.CreateUser(ctx, CreateUserInput{Email: "alice@hackclub.com", Role: RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := h.svc.CreateUser(ctx, CreateUserInput{Email: "bob@hackclub.com", Role: RoleUser})
	if err != nil {
		t.Fatal(err)
	}

	fa, err := h.svc.Upload(ctx, UploadInput{
		Name: "alice.txt", Body: strings.NewReader("hello alice"), Size: 11, OwnerUserID: alice.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if fa.OwnerUserID != alice.ID {
		t.Fatalf("fa.OwnerUserID = %q, want %q", fa.OwnerUserID, alice.ID)
	}

	fb, err := h.svc.Upload(ctx, UploadInput{
		Name: "bob.txt", Body: strings.NewReader("hello bob"), Size: 9, OwnerUserID: bob.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Upload link preserves owner_user_id.
	link, err := h.svc.CreateUploadLink(ctx, UploadLinkInput{
		Name: "from-link.txt", ExpiresAt: h.clock.now().Add(3600e9), OwnerUserID: alice.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	fl, err := h.svc.UploadWithLink(ctx, link.ID, LinkUpload{
		Name: "from-link.txt", Body: strings.NewReader("via link"), Size: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if fl.OwnerUserID != alice.ID {
		t.Fatalf("fl.OwnerUserID = %q, want %q", fl.OwnerUserID, alice.ID)
	}

	// List filtered by OwnerUserID.
	aliceFiles, err := h.svc.List(ctx, ListOptions{OwnerUserID: alice.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(aliceFiles) != 2 {
		t.Fatalf("len(aliceFiles) = %d, want 2", len(aliceFiles))
	}
	bobFiles, err := h.svc.List(ctx, ListOptions{OwnerUserID: bob.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(bobFiles) != 1 || bobFiles[0].ID != fb.ID {
		t.Fatalf("bobFiles = %+v", bobFiles)
	}

	// NamespaceAccessibleBy checks namespace ownership.
	ok, err := h.svc.NamespaceAccessibleBy(ctx, fa.Namespace, alice.ID)
	if err != nil || !ok {
		t.Fatalf("alice own namespace: ok=%v err=%v", ok, err)
	}
	ok, err = h.svc.NamespaceAccessibleBy(ctx, fa.Namespace, bob.ID)
	if err != nil || ok {
		t.Fatalf("bob should not access alice namespace: ok=%v err=%v", ok, err)
	}

	// StatsForOwner scopes counts.
	statsA, err := h.svc.StatsForOwner(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if statsA.Files != 2 {
		t.Fatalf("statsA.Files = %d, want 2", statsA.Files)
	}
}
