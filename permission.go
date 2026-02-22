package permission

import (
	"errors"
	"fmt"
	"sync"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/casbin/casbin/v2/persist"
)

var (
	ErrEnforcerNotInitialized = errors.New("enforcer not initialized")
	ErrInvalidModel           = errors.New("invalid model type")
	ErrPolicyNotFound         = errors.New("policy not found")
)

// ModelType represents the type of authorization model
type ModelType string

const (
	ModelRBAC           ModelType = "rbac"
	ModelRBACWithDomain ModelType = "rbac_with_domain"
	ModelACL            ModelType = "acl"
	ModelABAC           ModelType = "abac"
)

// Permission manages authorization using Casbin
type Permission struct {
	enforcer  *casbin.Enforcer
	modelType ModelType
	mu        sync.RWMutex
}

// Config holds the configuration for Permission
type Config struct {
	ModelType ModelType
	ModelPath string
	Adapter   persist.Adapter
}

// New creates a new Permission instance
func New(cfg Config) (*Permission, error) {
	var m model.Model
	var err error

	// Load model from file or use default
	if cfg.ModelPath != "" {
		m, err = model.NewModelFromFile(cfg.ModelPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load model from file: %w", err)
		}
	} else {
		// Use embedded default models
		modelText, err := getDefaultModel(cfg.ModelType)
		if err != nil {
			return nil, err
		}
		m, err = model.NewModelFromString(modelText)
		if err != nil {
			return nil, fmt.Errorf("failed to create model: %w", err)
		}
	}

	var enforcer *casbin.Enforcer
	if cfg.Adapter != nil {
		enforcer, err = casbin.NewEnforcer(m, cfg.Adapter)
	} else {
		enforcer, err = casbin.NewEnforcer(m)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to create enforcer: %w", err)
	}

	return &Permission{
		enforcer:  enforcer,
		modelType: cfg.ModelType,
	}, nil
}

// Enforce checks if the request is allowed
func (p *Permission) Enforce(params ...interface{}) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return p.enforcer.Enforce(params...)
}

// AddPolicy adds a policy rule
func (p *Permission) AddPolicy(params ...interface{}) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return p.enforcer.AddPolicy(params...)
}

// RemovePolicy removes a policy rule
func (p *Permission) RemovePolicy(params ...interface{}) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.enforcer == nil {
		return false, ErrEnforcerNotInitialized
	}

	return p.enforcer.RemovePolicy(params...)
}

// GetPolicy gets all policy rules
func (p *Permission) GetPolicy() ([][]string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.enforcer == nil {
		return nil, ErrEnforcerNotInitialized
	}

	return p.enforcer.GetPolicy()
}

// LoadPolicy reloads the policy from storage
func (p *Permission) LoadPolicy() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.enforcer == nil {
		return ErrEnforcerNotInitialized
	}

	return p.enforcer.LoadPolicy()
}

// SavePolicy saves the policy to storage
func (p *Permission) SavePolicy() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.enforcer == nil {
		return ErrEnforcerNotInitialized
	}

	return p.enforcer.SavePolicy()
}

// GetEnforcer returns the underlying Casbin enforcer
func (p *Permission) GetEnforcer() *casbin.Enforcer {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return p.enforcer
}

// getDefaultModel returns the default model text for the given type
func getDefaultModel(modelType ModelType) (string, error) {
	models := map[ModelType]string{
		ModelRBAC: `[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`,

		ModelRBACWithDomain: `[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act`,

		ModelACL: `[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act`,

		ModelABAC: `[request_definition]
r = sub, obj, act

[policy_definition]
p = sub_rule, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = eval(p.sub_rule) && r.obj == p.obj && r.act == p.act`,
	}

	modelText, ok := models[modelType]
	if !ok {
		return "", ErrInvalidModel
	}

	return modelText, nil
}
