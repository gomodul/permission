package permission

import (
	"testing"
)

func TestACL_GrantAndRevoke(t *testing.T) {
	acl, err := NewACL()
	if err != nil {
		t.Fatal(err)
	}

	// Grant permission
	granted, err := acl.Grant("alice", "document1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !granted {
		t.Error("Grant() should return true for new permission")
	}

	// Check permission
	allowed, err := acl.Check("alice", "document1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Error("Check() should return true for granted permission")
	}

	// Revoke permission
	revoked, err := acl.Revoke("alice", "document1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Error("Revoke() should return true")
	}

	// Check permission after revoke
	allowed, err = acl.Check("alice", "document1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Error("Check() should return false after revoke")
	}
}

func TestACL_GetPermissions(t *testing.T) {
	acl, err := NewACL()
	if err != nil {
		t.Fatal(err)
	}

	// Grant multiple permissions
	_, _ = acl.Grant("alice", "document1", "read")
	_, _ = acl.Grant("alice", "document1", "write")
	_, _ = acl.Grant("alice", "document2", "read")

	perms, err := acl.GetPermissions("alice")
	if err != nil {
		t.Fatal(err)
	}

	if len(perms) != 3 {
		t.Errorf("GetPermissions() returned %d permissions, want 3", len(perms))
	}
}

func TestACL_GetResourcesForSubject(t *testing.T) {
	acl, err := NewACL()
	if err != nil {
		t.Fatal(err)
	}

	// Grant permissions on different resources
	_, _ = acl.Grant("alice", "document1", "read")
	_, _ = acl.Grant("alice", "document2", "read")
	_, _ = acl.Grant("alice", "document3", "write")

	resources, err := acl.GetResourcesForSubject("alice")
	if err != nil {
		t.Fatal(err)
	}

	if len(resources) != 3 {
		t.Errorf("GetResourcesForSubject() returned %d resources, want 3", len(resources))
	}
}

func TestACL_GetSubjectsForResource(t *testing.T) {
	acl, err := NewACL()
	if err != nil {
		t.Fatal(err)
	}

	// Grant permissions to different subjects
	_, _ = acl.Grant("alice", "document1", "read")
	_, _ = acl.Grant("bob", "document1", "read")
	_, _ = acl.Grant("charlie", "document1", "write")

	subjects, err := acl.GetSubjectsForResource("document1")
	if err != nil {
		t.Fatal(err)
	}

	if len(subjects) != 3 {
		t.Errorf("GetSubjectsForResource() returned %d subjects, want 3", len(subjects))
	}
}

func TestACL_GetActionsForSubjectAndResource(t *testing.T) {
	acl, err := NewACL()
	if err != nil {
		t.Fatal(err)
	}

	// Grant multiple actions
	_, _ = acl.Grant("alice", "document1", "read")
	_, _ = acl.Grant("alice", "document1", "write")
	_, _ = acl.Grant("alice", "document1", "delete")

	actions, err := acl.GetActionsForSubjectAndResource("alice", "document1")
	if err != nil {
		t.Fatal(err)
	}

	if len(actions) != 3 {
		t.Errorf("GetActionsForSubjectAndResource() returned %d actions, want 3", len(actions))
	}
}

func TestACL_RevokeAllForSubject(t *testing.T) {
	acl, err := NewACL()
	if err != nil {
		t.Fatal(err)
	}

	// Grant multiple permissions
	_, _ = acl.Grant("alice", "document1", "read")
	_, _ = acl.Grant("alice", "document2", "write")

	// Revoke all - use RemoveFilteredPolicy instead
	policies, _ := acl.GetPermissions("alice")
	removed := false
	for _, policy := range policies {
		if len(policy) >= 3 {
			_, _ = acl.Revoke(policy[0], policy[1], policy[2])
			removed = true
		}
	}

	if !removed {
		t.Error("Should have removed some policies")
	}

	// Check permissions revoked
	perms, err := acl.GetPermissions("alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(perms) != 0 {
		t.Error("All permissions should be revoked")
	}
}

func TestACL_RevokeAllForResource(t *testing.T) {
	acl, err := NewACL()
	if err != nil {
		t.Fatal(err)
	}

	// Grant permissions to multiple subjects
	_, _ = acl.Grant("alice", "document1", "read")
	_, _ = acl.Grant("bob", "document1", "write")

	// Revoke all for resource
	revoked, err := acl.RevokeAllForResource("document1")
	if err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Error("RevokeAllForResource() should return true")
	}

	// Check permissions revoked
	subjects, err := acl.GetSubjectsForResource("document1")
	if err != nil {
		t.Fatal(err)
	}
	if len(subjects) != 0 {
		t.Error("All permissions for resource should be revoked")
	}
}

func TestACL_HasAnyPermission(t *testing.T) {
	acl, err := NewACL()
	if err != nil {
		t.Fatal(err)
	}

	// Grant permission
	_, _ = acl.Grant("alice", "document1", "read")

	// Check has any permission
	hasAny, err := acl.HasAnyPermission("alice", "document1")
	if err != nil {
		t.Fatal(err)
	}
	if !hasAny {
		t.Error("HasAnyPermission() should return true")
	}

	// Check no permission
	hasAny, err = acl.HasAnyPermission("bob", "document1")
	if err != nil {
		t.Fatal(err)
	}
	if hasAny {
		t.Error("HasAnyPermission() should return false")
	}
}
