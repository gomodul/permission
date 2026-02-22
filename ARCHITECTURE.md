# Architecture Guide

## Storage Strategies

### Overview

Gomodul Permission mendukung 3 strategi storage yang berbeda, masing-masing dengan trade-offs:

1. **File-based Storage**
2. **Database Storage**
3. **Database + Cache (Recommended)**

---

## 1. File-based Storage

### Use Case
- Development environment
- Small to medium applications (< 10k users)
- Static policies yang jarang berubah
- Applications yang perlu version control untuk policies

### Implementation

```go
import (
    fileadapter "github.com/casbin/casbin/v2/persist/file-adapter"
    "github.com/gomodul/permission"
)

adapter := fileadapter.NewAdapter("policy.csv")
rbac, _ := permission.NewRBAC(permission.Config{
    ModelType: permission.ModelRBAC,
    Adapter:   adapter,
})
```

### Performance Characteristics
- **Read**: O(n) - loads all policies into memory
- **Write**: O(n) - writes all policies to file
- **Latency**: ~1-10ms for small files
- **Throughput**: ~100-1000 ops/sec

### Pros & Cons

✅ **Pros:**
- Simple setup, no infrastructure
- Easy to version control (git)
- Zero cost
- Good for development

❌ **Cons:**
- Not scalable for large datasets
- File locking issues in concurrent writes
- No distributed support
- No transaction support

---

## 2. Database Storage

### Use Case
- Production applications
- Dynamic policies (frequently changing)
- Multi-instance deployments
- Need for ACID transactions

### Implementation

```go
import (
    "github.com/gomodul/permission"
    "github.com/gomodul/permission/adapter"
)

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

### Performance Characteristics
- **Read**: O(log n) with indexes
- **Write**: O(1) single insert
- **Latency**: ~5-20ms (network + DB)
- **Throughput**: ~500-5000 ops/sec

### Pros & Cons

✅ **Pros:**
- Scalable
- ACID transactions
- Distributed support
- Query flexibility
- Backup & recovery

❌ **Cons:**
- Database becomes bottleneck at high traffic
- Infrastructure cost
- Network latency on each check

---

## 3. Database + Cache (RECOMMENDED) 🏆

### Use Case
- **Production high-traffic applications**
- Applications with read-heavy workload (90%+ reads)
- Need for both consistency and performance
- Multi-instance deployments

### Architecture

```
┌─────────────┐
│   Request   │
└──────┬──────┘
       │
       v
┌──────────────────┐
│  Permission      │
│  Check           │
└──────┬───────────┘
       │
       v
┌──────────────────┐     Cache Miss     ┌──────────────┐
│  Cache Layer     │ ───────────────>   │  Database    │
│  (In-Memory)     │ <───────────────   │  (Postgres)  │
└──────────────────┘     Load & Cache   └──────────────┘
       │
       v
┌──────────────────┐
│  Response        │
└──────────────────┘
```

### Implementation

```go
import (
    "time"
    "github.com/gomodul/permission"
    "github.com/gomodul/permission/adapter"
)

// 1. Create database adapter
pgAdapter, _ := adapter.NewPostgresAdapter(adapter.PostgresConfig{
    Host:     "localhost",
    Port:     5432,
    User:     "postgres",
    Password: "password",
    DBName:   "permission_db",
})

// 2. Wrap with cache
cachedAdapter := adapter.NewCachedAdapter(adapter.CachedAdapterConfig{
    Adapter:  pgAdapter,
    TTL:      5 * time.Minute, // Cache TTL
    AutoSync: true,            // Auto sync to DB
})

// 3. Create permission instance
rbac, _ := permission.NewRBAC(permission.Config{
    ModelType: permission.ModelRBAC,
    Adapter:   cachedAdapter,
})
```

### Performance Characteristics
- **Read (Cache Hit)**: O(1) - ~0.1-1ms
- **Read (Cache Miss)**: O(log n) - ~5-20ms
- **Write**: O(1) + cache update - ~5-20ms
- **Throughput**: ~10,000-100,000+ ops/sec

### Cache Strategy

#### 1. **Cache-Aside Pattern**
```
Application checks cache first
├─ If hit: Return from cache (fast)
└─ If miss:
   ├─ Load from database
   ├─ Update cache
   └─ Return result
```

#### 2. **Write-Through**
```
On policy change:
├─ Write to database (source of truth)
├─ Update cache immediately
└─ Return success
```

#### 3. **TTL-based Invalidation**
```
Cache expires after TTL
├─ Ensures consistency
├─ Prevents stale data
└─ Automatic refresh
```

### Configuration Options

```go
type CachedAdapterConfig struct {
    Adapter  persist.Adapter  // Underlying database adapter
    TTL      time.Duration    // Cache TTL (0 = no expiration)
    AutoSync bool             // Auto sync to DB on changes
}
```

**Recommended TTL values:**
- High consistency needs: `1-5 minutes`
- Balanced: `5-15 minutes`
- Performance priority: `15-60 minutes`

### Cache Statistics

Monitor cache performance:

```go
stats := cachedAdapter.GetCacheStats()
fmt.Printf("Cache Size: %d\n", stats.Size)
fmt.Printf("Last Sync: %v\n", stats.LastSync)
fmt.Printf("Is Valid: %v\n", stats.IsValid)
```

### Pros & Cons

✅ **Pros:**
- **Ultra-fast reads** (~0.1-1ms from cache)
- **High throughput** (100k+ ops/sec possible)
- **Database as source of truth** (consistency)
- **Scalable** (cache per instance)
- **Auto-sync** on policy changes
- **TTL-based invalidation** (prevents stale data)

❌ **Cons:**
- More complex setup
- Memory overhead for cache
- Eventual consistency (during TTL)
- Need to manage cache invalidation

---

## Comparison Matrix

| Feature | File | Database | DB + Cache |
|---------|------|----------|------------|
| **Setup Complexity** | ⭐ Easy | ⭐⭐ Medium | ⭐⭐⭐ Complex |
| **Read Performance** | ⭐⭐ 1-10ms | ⭐⭐ 5-20ms | ⭐⭐⭐⭐⭐ 0.1-1ms |
| **Write Performance** | ⭐ 10-100ms | ⭐⭐⭐ 5-20ms | ⭐⭐⭐ 5-20ms |
| **Throughput** | ⭐⭐ 100-1k/s | ⭐⭐⭐ 0.5-5k/s | ⭐⭐⭐⭐⭐ 10-100k/s |
| **Scalability** | ⭐ Poor | ⭐⭐⭐⭐ Good | ⭐⭐⭐⭐⭐ Excellent |
| **Consistency** | ⭐⭐⭐⭐⭐ Strong | ⭐⭐⭐⭐⭐ Strong | ⭐⭐⭐⭐ Eventual |
| **Infrastructure Cost** | ⭐⭐⭐⭐⭐ Free | ⭐⭐⭐ Medium | ⭐⭐ Medium-High |
| **Distributed Support** | ❌ No | ✅ Yes | ✅ Yes |
| **Transaction Support** | ❌ No | ✅ Yes | ✅ Yes |

---

## When to Use Each Strategy

### Use File-based when:
- ✅ Development/testing
- ✅ Small application (< 10k users)
- ✅ Static policies
- ✅ Single instance
- ✅ No infrastructure budget

### Use Database when:
- ✅ Medium traffic (< 10k req/sec)
- ✅ Strong consistency required
- ✅ Dynamic policies
- ✅ Multi-instance deployment
- ✅ Need transactions

### Use Database + Cache when:
- ✅ **High traffic (> 10k req/sec)**
- ✅ **Read-heavy workload (90%+ reads)**
- ✅ **Need best performance**
- ✅ Multi-instance deployment
- ✅ Can tolerate eventual consistency (TTL-based)

---

## Migration Path

### From File to Database
```go
// 1. Export policies from file
fileAdapter := fileadapter.NewAdapter("policy.csv")
perm, _ := permission.New(permission.Config{
    ModelType: permission.ModelRBAC,
    Adapter:   fileAdapter,
})
policies, _ := perm.GetPolicy()

// 2. Import to database
dbAdapter, _ := adapter.NewPostgresAdapter(...)
perm2, _ := permission.New(permission.Config{
    ModelType: permission.ModelRBAC,
    Adapter:   dbAdapter,
})

for _, policy := range policies {
    perm2.AddPolicy(policy...)
}
```

### From Database to Database + Cache
```go
// Simply wrap existing adapter
dbAdapter, _ := adapter.NewPostgresAdapter(...)
cachedAdapter := adapter.NewCachedAdapter(adapter.CachedAdapterConfig{
    Adapter:  dbAdapter,
    TTL:      5 * time.Minute,
    AutoSync: true,
})

perm, _ := permission.New(permission.Config{
    ModelType: permission.ModelRBAC,
    Adapter:   cachedAdapter,
})
```

---

## Best Practices

### 1. Choose the Right TTL
```go
// High consistency (real-time updates important)
TTL: 1 * time.Minute

// Balanced (most use cases)
TTL: 5 * time.Minute

// Performance priority (policies rarely change)
TTL: 30 * time.Minute
```

### 2. Monitor Cache Performance
```go
ticker := time.NewTicker(1 * time.Minute)
go func() {
    for range ticker.C {
        stats := cachedAdapter.GetCacheStats()
        log.Printf("Cache size: %d, valid: %v", stats.Size, stats.IsValid)
    }
}()
```

### 3. Handle Cache Refresh
```go
// Manual refresh if needed
if !cachedAdapter.IsCacheValid() {
    cachedAdapter.RefreshCache(model)
}
```

### 4. Use Connection Pooling
```go
db.SetMaxOpenConns(25)
db.SetMaxIdleConns(5)
db.SetConnMaxLifetime(5 * time.Minute)
```

---

## Conclusion

For most production applications, **Database + Cache** is the recommended strategy because it provides:
- ⚡ Best performance (cache-level latency)
- 📈 High scalability (100k+ ops/sec)
- 💾 Data persistence (database)
- 🔄 Consistency (TTL-based refresh)

Start simple (File), graduate to Database when needed, and add Cache layer when traffic demands it.
