package permission

import "fmt"

// RBAC provides Role-Based Access Control functionality
type RBAC struct {
	*Permission
}

// NewRBAC creates a new RBAC instance
func NewRBAC(adapter ...interface{}) (*RBAC, error) {
	var cfg Config
	cfg.ModelType = ModelRBAC

	if len(adapter) > 0 {
		if a, ok := adapter[0].(Config); ok {
			cfg = a
			cfg.ModelType = ModelRBAC
		}
	}

	perm, err := New(cfg)
	if err != nil {
		return nil, err
	}

	return &RBAC{Permission: perm}, nil
}

// AddRoleForUser adds a role for a user
func (r *RBAC) AddRoleForUser(user, role string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return r.enforcer.AddRoleForUser(user, role)
}

// DeleteRoleForUser deletes a role for a user
func (r *RBAC) DeleteRoleForUser(user, role string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return r.enforcer.DeleteRoleForUser(user, role)
}

// DeleteRolesForUser deletes all roles for a user
func (r *RBAC) DeleteRolesForUser(user string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return r.enforcer.DeleteRolesForUser(user)
}

// GetRolesForUser gets all roles for a user
func (r *RBAC) GetRolesForUser(user string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return r.enforcer.GetRolesForUser(user)
}

// GetUsersForRole gets all users who have a role
func (r *RBAC) GetUsersForRole(role string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return r.enforcer.GetUsersForRole(role)
}

// HasRoleForUser checks if a user has a role
func (r *RBAC) HasRoleForUser(user, role string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return r.enforcer.HasRoleForUser(user, role)
}

// AddPermissionForUser adds a permission for a user
func (r *RBAC) AddPermissionForUser(user, resource, action string) (bool, error) {
	return r.AddPolicy(user, resource, action)
}

// DeletePermissionForUser deletes a permission for a user
func (r *RBAC) DeletePermissionForUser(user, resource, action string) (bool, error) {
	return r.RemovePolicy(user, resource, action)
}

// GetPermissionsForUser gets all permissions for a user
func (r *RBAC) GetPermissionsForUser(user string) ([][]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return r.enforcer.GetPermissionsForUser(user)
}

// HasPermissionForUser checks if a user has a permission
func (r *RBAC) HasPermissionForUser(user, resource, action string) (bool, error) {
	return r.Enforce(user, resource, action)
}

// GetImplicitPermissionsForUser gets implicit permissions for a user (includes role permissions)
func (r *RBAC) GetImplicitPermissionsForUser(user string) ([][]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	perms, err := r.enforcer.GetImplicitPermissionsForUser(user)
	if err != nil {
		return nil, err
	}

	return perms, nil
}

// RBACWithDomain provides Role-Based Access Control with domain/tenant support
type RBACWithDomain struct {
	*Permission
}

// NewRBACWithDomain creates a new RBAC with domain instance
func NewRBACWithDomain(adapter ...interface{}) (*RBACWithDomain, error) {
	var cfg Config
	cfg.ModelType = ModelRBACWithDomain

	if len(adapter) > 0 {
		if a, ok := adapter[0].(Config); ok {
			cfg = a
			cfg.ModelType = ModelRBACWithDomain
		}
	}

	perm, err := New(cfg)
	if err != nil {
		return nil, err
	}

	return &RBACWithDomain{Permission: perm}, nil
}

// AddRoleForUserInDomain adds a role for a user in a specific domain
func (r *RBACWithDomain) AddRoleForUserInDomain(user, role, domain string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return r.enforcer.AddRoleForUser(user, role, domain)
}

// DeleteRoleForUserInDomain deletes a role for a user in a specific domain
func (r *RBACWithDomain) DeleteRoleForUserInDomain(user, role, domain string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return r.enforcer.DeleteRoleForUser(user, role, domain)
}

// GetRolesForUserInDomain gets all roles for a user in a specific domain
func (r *RBACWithDomain) GetRolesForUserInDomain(user, domain string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return r.enforcer.GetRolesForUser(user, domain)
}

// GetUsersForRoleInDomain gets all users who have a role in a specific domain
func (r *RBACWithDomain) GetUsersForRoleInDomain(role, domain string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	roles, err := r.enforcer.GetRolesForUser(role, domain)
	if err != nil {
		return nil, err
	}

	return roles, nil
}

// HasRoleForUserInDomain checks if a user has a role in a specific domain
func (r *RBACWithDomain) HasRoleForUserInDomain(user, role, domain string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return r.enforcer.HasRoleForUser(user, role, domain)
}

// AddPermissionForUserInDomain adds a permission for a user in a specific domain
func (r *RBACWithDomain) AddPermissionForUserInDomain(user, domain, resource, action string) (bool, error) {
	return r.AddPolicy(user, domain, resource, action)
}

// DeletePermissionForUserInDomain deletes a permission for a user in a specific domain
func (r *RBACWithDomain) DeletePermissionForUserInDomain(user, domain, resource, action string) (bool, error) {
	return r.RemovePolicy(user, domain, resource, action)
}

// HasPermissionForUserInDomain checks if a user has a permission in a specific domain
func (r *RBACWithDomain) HasPermissionForUserInDomain(user, domain, resource, action string) (bool, error) {
	return r.Enforce(user, domain, resource, action)
}

// GetPermissionsForUserInDomain gets all permissions for a user in a specific domain
func (r *RBACWithDomain) GetPermissionsForUserInDomain(user, domain string) ([][]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	allPerms, err := r.enforcer.GetPermissionsForUser(user)
	if err != nil {
		return nil, err
	}

	var result [][]string
	for _, perm := range allPerms {
		if len(perm) >= 2 && perm[1] == domain {
			result = append(result, perm)
		}
	}

	return result, nil
}

// GetDomainsForUser gets all domains for a user
func (r *RBACWithDomain) GetDomainsForUser(user string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	allRoles, err := r.enforcer.GetFilteredGroupingPolicy(0, user)
	if err != nil {
		return nil, err
	}

	domains := make(map[string]bool)
	for _, role := range allRoles {
		if len(role) >= 3 {
			domains[role[2]] = true
		}
	}

	result := make([]string, 0, len(domains))
	for domain := range domains {
		result = append(result, domain)
	}

	return result, nil
}

// GetAllRoles gets all roles in the system
func (r *RBAC) GetAllRoles() ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return r.enforcer.GetAllRoles()
}

// GetAllSubjects gets all subjects (users) in the system
func (r *RBAC) GetAllSubjects() ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return r.enforcer.GetAllSubjects()
}

// DeleteRole deletes a role and removes all users from this role
func (r *RBAC) DeleteRole(role string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	// Delete all policies associated with this role
	_, err := r.enforcer.DeleteRole(role)
	if err != nil {
		return false, fmt.Errorf("failed to delete role: %w", err)
	}

	return true, nil
}

// DeleteUser deletes a user and removes all their permissions and roles
func (r *RBAC) DeleteUser(user string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	// Delete user's roles
	_, err := r.enforcer.DeleteUser(user)
	if err != nil {
		return false, fmt.Errorf("failed to delete user: %w", err)
	}

	return true, nil
}
