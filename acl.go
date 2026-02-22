package permission

// ACL provides Access Control List functionality
type ACL struct {
	*Permission
}

// NewACL creates a new ACL instance
func NewACL(adapter ...interface{}) (*ACL, error) {
	var cfg Config
	cfg.ModelType = ModelACL

	if len(adapter) > 0 {
		if a, ok := adapter[0].(Config); ok {
			cfg = a
			cfg.ModelType = ModelACL
		}
	}

	perm, err := New(cfg)
	if err != nil {
		return nil, err
	}

	return &ACL{Permission: perm}, nil
}

// Grant grants a permission to a subject for a resource and action
func (a *ACL) Grant(subject, resource, action string) (bool, error) {
	return a.AddPolicy(subject, resource, action)
}

// Revoke revokes a permission from a subject for a resource and action
func (a *ACL) Revoke(subject, resource, action string) (bool, error) {
	return a.RemovePolicy(subject, resource, action)
}

// Check checks if a subject has permission for a resource and action
func (a *ACL) Check(subject, resource, action string) (bool, error) {
	return a.Enforce(subject, resource, action)
}

// GetPermissions gets all permissions for a subject
func (a *ACL) GetPermissions(subject string) ([][]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return a.enforcer.GetPermissionsForUser(subject)
}

// GetSubjectsForResource gets all subjects that have permissions on a resource
func (a *ACL) GetSubjectsForResource(resource string) ([]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	policies, err := a.enforcer.GetPolicy()
	if err != nil {
		return nil, err
	}

	subjectsMap := make(map[string]bool)
	for _, policy := range policies {
		if len(policy) >= 2 && policy[1] == resource {
			subjectsMap[policy[0]] = true
		}
	}

	subjects := make([]string, 0, len(subjectsMap))
	for subject := range subjectsMap {
		subjects = append(subjects, subject)
	}

	return subjects, nil
}

// GetResourcesForSubject gets all resources that a subject has permissions on
func (a *ACL) GetResourcesForSubject(subject string) ([]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	policies, err := a.enforcer.GetPermissionsForUser(subject)
	if err != nil {
		return nil, err
	}

	resourcesMap := make(map[string]bool)
	for _, policy := range policies {
		if len(policy) >= 2 {
			resourcesMap[policy[1]] = true
		}
	}

	resources := make([]string, 0, len(resourcesMap))
	for resource := range resourcesMap {
		resources = append(resources, resource)
	}

	return resources, nil
}

// GetActionsForSubjectAndResource gets all actions that a subject can perform on a resource
func (a *ACL) GetActionsForSubjectAndResource(subject, resource string) ([]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	policies, err := a.enforcer.GetPermissionsForUser(subject)
	if err != nil {
		return nil, err
	}

	actions := make([]string, 0)
	for _, policy := range policies {
		if len(policy) >= 3 && policy[1] == resource {
			actions = append(actions, policy[2])
		}
	}

	return actions, nil
}

// RevokeAllForSubject revokes all permissions for a subject
func (a *ACL) RevokeAllForSubject(subject string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	_, err := a.enforcer.DeleteUser(subject)
	if err != nil {
		return false, err
	}

	return true, nil
}

// RevokeAllForResource revokes all permissions for a resource
func (a *ACL) RevokeAllForResource(resource string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	policies, err := a.enforcer.GetPolicy()
	if err != nil {
		return false, err
	}

	removed := false
	for _, policy := range policies {
		if len(policy) >= 2 && policy[1] == resource {
			_, err := a.enforcer.RemovePolicy(policy)
			if err != nil {
				return false, err
			}
			removed = true
		}
	}

	return removed, nil
}

// GetAllSubjects gets all subjects in the ACL
func (a *ACL) GetAllSubjects() ([]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return a.enforcer.GetAllSubjects()
}

// GetAllResources gets all resources in the ACL
func (a *ACL) GetAllResources() ([]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	policies, err := a.enforcer.GetPolicy()
	if err != nil {
		return nil, err
	}

	resourcesMap := make(map[string]bool)
	for _, policy := range policies {
		if len(policy) >= 2 {
			resourcesMap[policy[1]] = true
		}
	}

	resources := make([]string, 0, len(resourcesMap))
	for resource := range resourcesMap {
		resources = append(resources, resource)
	}

	return resources, nil
}

// HasAnyPermission checks if a subject has any permission on a resource
func (a *ACL) HasAnyPermission(subject, resource string) (bool, error) {
	actions, err := a.GetActionsForSubjectAndResource(subject, resource)
	if err != nil {
		return false, err
	}
	return len(actions) > 0, nil
}
