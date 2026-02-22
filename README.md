# Permission

A comprehensive authorization library for Go using [Casbin](https://casbin.org/). Supports multiple authorization models including RBAC, ACL, ABAC, and multi-tenant RBAC.

## Features

- **Multiple Authorization Models**
  - RBAC (Role-Based Access Control)
  - RBAC with Domains (Multi-tenant support)
  - ACL (Access Control List)
  - ABAC (Attribute-Based Access Control)

- **Easy to Use API**
  - Simple and intuitive methods for each model
  - Type-safe operations
  - Thread-safe operations with mutex locks

- **HTTP Middleware**
  - Ready-to-use HTTP middleware for authorization
  - Customizable extractors for subject, resource, and action
  - Context support for passing authorization info

- **Flexible Storage**
  - File-based storage
  - Database adapters (via Casbin adapters)
  - In-memory storage
  - Custom adapter support

## Installation

```bash
go get github.com/gomodul/permission
```

## Quick Start

### RBAC (Role-Based Access Control)

```go
package main

import (
    "github.com/gomodul/permission"
    "log"
)

func main() {
    // Create RBAC instance
    rbac, err := permission.NewRBAC()
    if err != nil {
        log.Fatal(err)
    }

    // Add role for user
    rbac.AddRoleForUser("alice", "admin")

    // Add permission for role
    rbac.AddPolicy("admin", "data", "read")
    rbac.AddPolicy("admin", "data", "write")

    // Check permission
    allowed, _ := rbac.HasPermissionForUser("alice", "data", "read")
    if allowed {
        // Alice can read data
    }
}
```

### ACL (Access Control List)

```go
acl, err := permission.NewACL()
if err != nil {
    log.Fatal(err)
}

// Grant permission directly to user
acl.Grant("alice", "document1", "read")
acl.Grant("alice", "document1", "write")

// Check permission
allowed, _ := acl.Check("alice", "document1", "read")
```

### RBAC with Domains (Multi-tenant)

```go
rbacDomain, err := permission.NewRBACWithDomain()
if err != nil {
    log.Fatal(err)
}

// Add role for user in specific domain
rbacDomain.AddRoleForUserInDomain("alice", "admin", "tenant1")
rbacDomain.AddRoleForUserInDomain("alice", "member", "tenant2")

// Add permissions for domain
rbacDomain.AddPolicy("admin", "tenant1", "data", "read")

// Check permission in domain
allowed, _ := rbacDomain.HasPermissionForUserInDomain("alice", "tenant1", "data", "read")
```

### HTTP Middleware

```go
package main

import (
    "github.com/gomodul/permission"
    "net/http"
)

func main() {
    rbac, _ := permission.NewRBAC()

    // Setup permissions
    rbac.AddRoleForUser("alice", "admin")
    rbac.AddPolicy("admin", "/api/users", "read")

    // Create middleware
    authMiddleware := permission.Middleware(permission.MiddlewareConfig{
        Permission: rbac.Permission,
        SubjectExtractor: func(r *http.Request) string {
            return r.Header.Get("X-User")
        },
        ResourceExtractor: func(r *http.Request) string {
            return r.URL.Path
        },
        ActionExtractor: permission.DefaultActionExtractor,
    })

    // Protected handler
    handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Write([]byte("Authorized!"))
    })

    http.Handle("/api/users", authMiddleware(handler))
    http.ListenAndServe(":8080", nil)
}
```

## API Reference

### RBAC

```go
// User and Role Management
AddRoleForUser(user, role string) (bool, error)
DeleteRoleForUser(user, role string) (bool, error)
GetRolesForUser(user string) ([]string, error)
GetUsersForRole(role string) ([]string, error)
HasRoleForUser(user, role string) (bool, error)

// Permission Management
AddPermissionForUser(user, resource, action string) (bool, error)
DeletePermissionForUser(user, resource, action string) (bool, error)
GetPermissionsForUser(user string) ([][]string, error)
HasPermissionForUser(user, resource, action string) (bool, error)
GetImplicitPermissionsForUser(user string) ([][]string, error)

// Administrative
GetAllRoles() ([]string, error)
GetAllSubjects() ([]string, error)
DeleteRole(role string) (bool, error)
DeleteUser(user string) (bool, error)
```

### ACL

```go
// Permission Management
Grant(subject, resource, action string) (bool, error)
Revoke(subject, resource, action string) (bool, error)
Check(subject, resource, action string) (bool, error)

// Query Operations
GetPermissions(subject string) ([][]string, error)
GetSubjectsForResource(resource string) ([]string, error)
GetResourcesForSubject(subject string) ([]string, error)
GetActionsForSubjectAndResource(subject, resource string) ([]string, error)

// Bulk Operations
RevokeAllForSubject(subject string) (bool, error)
RevokeAllForResource(resource string) (bool, error)

// Administrative
GetAllSubjects() ([]string, error)
GetAllResources() ([]string, error)
HasAnyPermission(subject, resource string) (bool, error)
```

### RBAC with Domain

```go
// Domain-specific operations
AddRoleForUserInDomain(user, role, domain string) (bool, error)
DeleteRoleForUserInDomain(user, role, domain string) (bool, error)
GetRolesForUserInDomain(user, domain string) ([]string, error)
HasRoleForUserInDomain(user, role, domain string) (bool, error)
AddPermissionForUserInDomain(user, domain, resource, action string) (bool, error)
HasPermissionForUserInDomain(user, domain, resource, action string) (bool, error)
GetPermissionsForUserInDomain(user, domain string) ([][]string, error)
GetDomainsForUser(user string) ([]string, error)
```

## Storage Strategies

The library supports 3 storage strategies:

### 1. File-based (Simple)
```go
import fileadapter "github.com/casbin/casbin/v2/persist/file-adapter"

adapter := fileadapter.NewAdapter("policy.csv")
rbac, _ := permission.NewRBAC(permission.Config{
    ModelType: permission.ModelRBAC,
    Adapter:   adapter,
})
```

### 2. Database (PostgreSQL)
```go
import "github.com/gomodul/permission/adapter"

pgAdapter, _ := adapter.NewPostgresAdapter(adapter.PostgresConfig{
    Host:     "localhost",
    Port:     5432,
    User:     "postgres",
    Password: "password",
    DBName:   "permission_db",
})

rbac, _ := permission.NewRBAC(permission.Config{
    ModelType: permission.ModelRBAC,
    Adapter:   pgAdapter,
})
```

### 3. Database + Cache (RECOMMENDED for Production) 🏆
```go
import (
    "time"
    "github.com/gomodul/permission/adapter"
)

// Create database adapter
pgAdapter, _ := adapter.NewPostgresAdapter(...)

// Wrap with cache
cachedAdapter := adapter.NewCachedAdapter(adapter.CachedAdapterConfig{
    Adapter:  pgAdapter,
    TTL:      5 * time.Minute,
    AutoSync: true,
})

rbac, _ := permission.NewRBAC(permission.Config{
    ModelType: permission.ModelRBAC,
    Adapter:   cachedAdapter,
})
```

**Performance:**
- File: ~1-10ms, ~100-1k ops/sec
- Database: ~5-20ms, ~500-5k ops/sec
- **Database + Cache: ~0.1-1ms, ~10k-100k+ ops/sec**

See [ARCHITECTURE.md](./ARCHITECTURE.md) for detailed comparison.

## Policy Management

**Q: Harus add policy dari code atau bisa langsung dari database?**

**A: BISA LANGSUNG DARI DATABASE!** ✅

Policy **otomatis di-load** dari database saat aplikasi start. TIDAK perlu add dari code setiap kali restart!

See [POLICY_MANAGEMENT.md](./POLICY_MANAGEMENT.md) for detailed guide.

### Quick Example:

```go
// Saat aplikasi start
rbac, _ := permission.NewRBAC(permission.Config{
    Adapter: pgAdapter,
})

// Policy OTOMATIS load dari database! ✅
// Langsung bisa digunakan
allowed, _ := rbac.HasPermissionForUser("alice", "data", "read")
```

**Manage policy via:**
1. Initial seed (run once)
2. Admin Panel CLI (`examples/admin_panel/`)
3. REST API (`examples/rest_api/`)

## Examples

See the [examples](./examples) directory for complete working examples:

### Basic Examples
- [RBAC Example](./examples/rbac/main.go) - Basic role-based authorization
- [ACL Example](./examples/acl/main.go) - Direct permission management
- [RBAC with Domain Example](./examples/rbac_with_domain/main.go) - Multi-tenant support
- [HTTP Middleware Example](./examples/middleware/main.go) - Web integration

### Advanced Examples
- [Policy Management](./examples/policy_management/main.go) - Database auto-load demo
- [Admin Panel](./examples/admin_panel/main.go) - CLI tool for managing policies
- [REST API](./examples/rest_api/main.go) - HTTP API for policy management
- [Cached DB](./examples/cached_db/main.go) - Production setup with cache

## Models

The library includes pre-configured authorization models:

- `models/rbac_model.conf` - Basic RBAC model
- `models/rbac_with_domains_model.conf` - Multi-tenant RBAC model
- `models/acl_model.conf` - Access Control List model
- `models/abac_model.conf` - Attribute-Based Access Control model

You can also provide custom models:

```go
cfg := permission.Config{
    ModelType: permission.ModelRBAC,
    ModelPath: "path/to/custom/model.conf",
}
perm, _ := permission.New(cfg)
```

## Thread Safety

All operations are thread-safe. The library uses read-write mutexes to ensure safe concurrent access.

## License

MIT

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Credits

This library is built on top of [Casbin](https://casbin.org/), a powerful authorization library.
