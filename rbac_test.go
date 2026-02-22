package permission

import (
	"testing"
)

func TestRBAC_AddRoleForUser(t *testing.T) {
	rbac, err := NewRBAC()
	if err != nil {
		t.Fatal(err)
	}

	// Add role
	added, err := rbac.AddRoleForUser("alice", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !added {
		t.Error("AddRoleForUser() should return true for new role")
	}

	// Check role
	hasRole, err := rbac.HasRoleForUser("alice", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !hasRole {
		t.Error("HasRoleForUser() should return true for existing role")
	}
}

func TestRBAC_Permission(t *testing.T) {
	rbac, err := NewRBAC()
	if err != nil {
		t.Fatal(err)
	}

	// Setup
	_, _ = rbac.AddRoleForUser("alice", "admin")
	_, _ = rbac.AddPolicy("admin", "data", "read")
	_, _ = rbac.AddPolicy("admin", "data", "write")

	// Test implicit permission through role
	allowed, err := rbac.HasPermissionForUser("alice", "data", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Error("User with admin role should have read permission")
	}

	allowed, err = rbac.HasPermissionForUser("alice", "data", "write")
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Error("User with admin role should have write permission")
	}

	allowed, err = rbac.HasPermissionForUser("alice", "data", "delete")
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Error("User with admin role should not have delete permission")
	}
}

func TestRBAC_GetRolesForUser(t *testing.T) {
	rbac, err := NewRBAC()
	if err != nil {
		t.Fatal(err)
	}

	// Add multiple roles
	_, _ = rbac.AddRoleForUser("alice", "admin")
	_, _ = rbac.AddRoleForUser("alice", "member")

	roles, err := rbac.GetRolesForUser("alice")
	if err != nil {
		t.Fatal(err)
	}

	if len(roles) != 2 {
		t.Errorf("GetRolesForUser() returned %d roles, want 2", len(roles))
	}
}

func TestRBAC_DeleteRole(t *testing.T) {
	rbac, err := NewRBAC()
	if err != nil {
		t.Fatal(err)
	}

	// Setup
	_, _ = rbac.AddRoleForUser("alice", "admin")
	_, _ = rbac.AddPolicy("admin", "data", "read")

	// Delete role
	deleted, err := rbac.DeleteRole("admin")
	if err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Error("DeleteRole() should return true")
	}

	// Check user no longer has permission
	allowed, err := rbac.HasPermissionForUser("alice", "data", "read")
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Error("User should not have permission after role deletion")
	}
}

func TestRBACWithDomain_AddRoleInDomain(t *testing.T) {
	rbacDomain, err := NewRBACWithDomain()
	if err != nil {
		t.Fatal(err)
	}

	// Add role in domain
	added, err := rbacDomain.AddRoleForUserInDomain("alice", "admin", "tenant1")
	if err != nil {
		t.Fatal(err)
	}
	if !added {
		t.Error("AddRoleForUserInDomain() should return true")
	}

	// Check role in domain
	hasRole, err := rbacDomain.HasRoleForUserInDomain("alice", "admin", "tenant1")
	if err != nil {
		t.Fatal(err)
	}
	if !hasRole {
		t.Error("HasRoleForUserInDomain() should return true")
	}

	// Check role in different domain
	hasRole, err = rbacDomain.HasRoleForUserInDomain("alice", "admin", "tenant2")
	if err != nil {
		t.Fatal(err)
	}
	if hasRole {
		t.Error("HasRoleForUserInDomain() should return false for different domain")
	}
}

func TestRBACWithDomain_PermissionInDomain(t *testing.T) {
	rbacDomain, err := NewRBACWithDomain()
	if err != nil {
		t.Fatal(err)
	}

	// Setup
	_, _ = rbacDomain.AddRoleForUserInDomain("alice", "admin", "tenant1")
	_, _ = rbacDomain.AddPolicy("admin", "tenant1", "data", "read")

	// Test permission in domain
	allowed, err := rbacDomain.HasPermissionForUserInDomain("alice", "tenant1", "data", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Error("User should have permission in their domain")
	}

	// Test permission in different domain
	allowed, err = rbacDomain.HasPermissionForUserInDomain("alice", "tenant2", "data", "read")
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Error("User should not have permission in different domain")
	}
}

func TestRBACWithDomain_GetDomainsForUser(t *testing.T) {
	rbacDomain, err := NewRBACWithDomain()
	if err != nil {
		t.Fatal(err)
	}

	// Add roles in multiple domains
	_, _ = rbacDomain.AddRoleForUserInDomain("alice", "admin", "tenant1")
	_, _ = rbacDomain.AddRoleForUserInDomain("alice", "member", "tenant2")

	domains, err := rbacDomain.GetDomainsForUser("alice")
	if err != nil {
		t.Fatal(err)
	}

	if len(domains) != 2 {
		t.Errorf("GetDomainsForUser() returned %d domains, want 2", len(domains))
	}
}
