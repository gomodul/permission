package permission

import "fmt"

// ABAC provides Attribute-Based Access Control functionality
type ABAC struct {
	*Permission
}

// NewABAC creates a new ABAC instance
func NewABAC(adapter ...interface{}) (*ABAC, error) {
	var cfg Config
	cfg.ModelType = ModelABAC

	if len(adapter) > 0 {
		if a, ok := adapter[0].(Config); ok {
			cfg = a
			cfg.ModelType = ModelABAC
		}
	}

	perm, err := New(cfg)
	if err != nil {
		return nil, err
	}

	return &ABAC{Permission: perm}, nil
}

// AddAttributeRule adds an attribute-based rule
// The rule should be a valid expression that evaluates subject attributes
// Example: "r.sub.Age >= 18 && r.sub.Role == 'member'"
func (a *ABAC) AddAttributeRule(rule, resource, action string) (bool, error) {
	return a.AddPolicy(rule, resource, action)
}

// RemoveAttributeRule removes an attribute-based rule
func (a *ABAC) RemoveAttributeRule(rule, resource, action string) (bool, error) {
	return a.RemovePolicy(rule, resource, action)
}

// CheckWithAttributes checks if the given attributes satisfy the permission rules
// attributes should be a map or struct containing subject attributes
func (a *ABAC) CheckWithAttributes(attributes interface{}, resource, action string) (bool, error) {
	return a.Enforce(attributes, resource, action)
}

// GetRulesForResource gets all attribute rules for a specific resource
func (a *ABAC) GetRulesForResource(resource string) ([][]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	allPolicies, err := a.enforcer.GetPolicy()
	if err != nil {
		return nil, err
	}

	var rules [][]string
	for _, policy := range allPolicies {
		if len(policy) >= 2 && policy[1] == resource {
			rules = append(rules, policy)
		}
	}

	return rules, nil
}

// GetRulesForAction gets all attribute rules for a specific action
func (a *ABAC) GetRulesForAction(action string) ([][]string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	allPolicies, err := a.enforcer.GetPolicy()
	if err != nil {
		return nil, err
	}

	var rules [][]string
	for _, policy := range allPolicies {
		if len(policy) >= 3 && policy[2] == action {
			rules = append(rules, policy)
		}
	}

	return rules, nil
}

// GetAllRules gets all attribute-based rules
func (a *ABAC) GetAllRules() ([][]string, error) {
	return a.GetPolicy()
}

// RemoveAllRulesForResource removes all rules for a specific resource
func (a *ABAC) RemoveAllRulesForResource(resource string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	allPolicies, err := a.enforcer.GetPolicy()
	if err != nil {
		return false, err
	}

	removed := false
	for _, policy := range allPolicies {
		if len(policy) >= 2 && policy[1] == resource {
			_, err := a.enforcer.RemovePolicy(policy)
			if err != nil {
				return false, fmt.Errorf("failed to remove policy: %w", err)
			}
			removed = true
		}
	}

	return removed, nil
}

// Example attribute structures for documentation

// UserAttributes represents common user attributes for ABAC
type UserAttributes struct {
	ID         string
	Role       string
	Department string
	Age        int
	Level      int
	Tags       []string
}

// ResourceAttributes represents common resource attributes for ABAC
type ResourceAttributes struct {
	ID         string
	Owner      string
	Department string
	Privacy    string
	Tags       []string
}

// RequestContext provides context for ABAC evaluation
type RequestContext struct {
	User     interface{}
	Resource interface{}
	Time     interface{}
	Location interface{}
}

// CheckWithContext checks permission with full request context
func (a *ABAC) CheckWithContext(ctx RequestContext, resource, action string) (bool, error) {
	// The context can be used in attribute rules
	// Example rule: "r.sub.User.Role == 'admin' || (r.sub.User.Department == r.sub.Resource.Department && r.sub.Time.Hour >= 9 && r.sub.Time.Hour <= 17)"
	return a.Enforce(ctx, resource, action)
}
