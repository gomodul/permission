package permission

import (
	"context"
	"net/http"
)

// SubjectExtractor is a function that extracts the subject (user) from the request
type SubjectExtractor func(*http.Request) string

// ResourceExtractor is a function that extracts the resource from the request
type ResourceExtractor func(*http.Request) string

// ActionExtractor is a function that extracts the action from the request
type ActionExtractor func(*http.Request) string

// DomainExtractor is a function that extracts the domain from the request (for multi-tenant)
type DomainExtractor func(*http.Request) string

// MiddlewareConfig holds configuration for the HTTP middleware
type MiddlewareConfig struct {
	Permission        *Permission
	SubjectExtractor  SubjectExtractor
	ResourceExtractor ResourceExtractor
	ActionExtractor   ActionExtractor
	DomainExtractor   DomainExtractor
	UnauthorizedHandler http.Handler
}

// DefaultUnauthorizedHandler returns a default 403 Forbidden response
func DefaultUnauthorizedHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Forbidden", http.StatusForbidden)
	})
}

// Middleware creates an HTTP middleware for authorization
func Middleware(cfg MiddlewareConfig) func(http.Handler) http.Handler {
	if cfg.UnauthorizedHandler == nil {
		cfg.UnauthorizedHandler = DefaultUnauthorizedHandler()
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			subject := cfg.SubjectExtractor(r)
			resource := cfg.ResourceExtractor(r)
			action := cfg.ActionExtractor(r)

			var allowed bool
			var err error

			if cfg.DomainExtractor != nil {
				domain := cfg.DomainExtractor(r)
				allowed, err = cfg.Permission.Enforce(subject, domain, resource, action)
			} else {
				allowed, err = cfg.Permission.Enforce(subject, resource, action)
			}

			if err != nil || !allowed {
				cfg.UnauthorizedHandler.ServeHTTP(w, r)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// ContextKey is a custom type for context keys
type ContextKey string

const (
	// SubjectContextKey is the key for storing subject in context
	SubjectContextKey ContextKey = "permission:subject"
	// ResourceContextKey is the key for storing resource in context
	ResourceContextKey ContextKey = "permission:resource"
	// ActionContextKey is the key for storing action in context
	ActionContextKey ContextKey = "permission:action"
	// DomainContextKey is the key for storing domain in context
	DomainContextKey ContextKey = "permission:domain"
)

// MiddlewareWithContext creates an HTTP middleware that stores auth info in context
func MiddlewareWithContext(cfg MiddlewareConfig) func(http.Handler) http.Handler {
	if cfg.UnauthorizedHandler == nil {
		cfg.UnauthorizedHandler = DefaultUnauthorizedHandler()
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			subject := cfg.SubjectExtractor(r)
			resource := cfg.ResourceExtractor(r)
			action := cfg.ActionExtractor(r)

			ctx := context.WithValue(r.Context(), SubjectContextKey, subject)
			ctx = context.WithValue(ctx, ResourceContextKey, resource)
			ctx = context.WithValue(ctx, ActionContextKey, action)

			var allowed bool
			var err error

			if cfg.DomainExtractor != nil {
				domain := cfg.DomainExtractor(r)
				ctx = context.WithValue(ctx, DomainContextKey, domain)
				allowed, err = cfg.Permission.Enforce(subject, domain, resource, action)
			} else {
				allowed, err = cfg.Permission.Enforce(subject, resource, action)
			}

			if err != nil || !allowed {
				cfg.UnauthorizedHandler.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// GetSubjectFromContext extracts the subject from the request context
func GetSubjectFromContext(ctx context.Context) string {
	if subject, ok := ctx.Value(SubjectContextKey).(string); ok {
		return subject
	}
	return ""
}

// GetResourceFromContext extracts the resource from the request context
func GetResourceFromContext(ctx context.Context) string {
	if resource, ok := ctx.Value(ResourceContextKey).(string); ok {
		return resource
	}
	return ""
}

// GetActionFromContext extracts the action from the request context
func GetActionFromContext(ctx context.Context) string {
	if action, ok := ctx.Value(ActionContextKey).(string); ok {
		return action
	}
	return ""
}

// GetDomainFromContext extracts the domain from the request context
func GetDomainFromContext(ctx context.Context) string {
	if domain, ok := ctx.Value(DomainContextKey).(string); ok {
		return domain
	}
	return ""
}

// DefaultSubjectExtractor extracts subject from Authorization header or query param
func DefaultSubjectExtractor(r *http.Request) string {
	// Try to get from Authorization header
	if auth := r.Header.Get("Authorization"); auth != "" {
		return auth
	}
	// Try to get from query parameter
	if user := r.URL.Query().Get("user"); user != "" {
		return user
	}
	return "anonymous"
}

// DefaultResourceExtractor extracts resource from URL path
func DefaultResourceExtractor(r *http.Request) string {
	return r.URL.Path
}

// DefaultActionExtractor extracts action from HTTP method
func DefaultActionExtractor(r *http.Request) string {
	method := r.Method
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return "read"
	case http.MethodPost:
		return "create"
	case http.MethodPut, http.MethodPatch:
		return "update"
	case http.MethodDelete:
		return "delete"
	default:
		return "unknown"
	}
}

// DefaultDomainExtractor extracts domain from X-Domain header or subdomain
func DefaultDomainExtractor(r *http.Request) string {
	// Try to get from custom header
	if domain := r.Header.Get("X-Domain"); domain != "" {
		return domain
	}
	// Try to get from query parameter
	if domain := r.URL.Query().Get("domain"); domain != "" {
		return domain
	}
	return "default"
}

// RequirePermission is a convenience function for simple permission checks
func RequirePermission(perm *Permission, subject, resource, action string) func(http.Handler) http.Handler {
	return Middleware(MiddlewareConfig{
		Permission: perm,
		SubjectExtractor: func(r *http.Request) string {
			return subject
		},
		ResourceExtractor: func(r *http.Request) string {
			return resource
		},
		ActionExtractor: func(r *http.Request) string {
			return action
		},
	})
}
