package adapter

import (
	"sync"
	"time"

	"github.com/casbin/casbin/v2/model"
	"github.com/casbin/casbin/v2/persist"
)

// CachedAdapter wraps any Casbin adapter with an in-memory cache
type CachedAdapter struct {
	adapter  persist.Adapter
	cache    [][]string
	cacheMu  sync.RWMutex
	ttl      time.Duration
	lastSync time.Time
	autoSync bool
	syncMu   sync.Mutex
}

// CachedAdapterConfig holds configuration for CachedAdapter
type CachedAdapterConfig struct {
	Adapter  persist.Adapter
	TTL      time.Duration // Cache TTL, 0 means no expiration
	AutoSync bool          // Auto sync to DB on policy changes
}

// NewCachedAdapter creates a new cached adapter
func NewCachedAdapter(cfg CachedAdapterConfig) *CachedAdapter {
	if cfg.TTL == 0 {
		cfg.TTL = 5 * time.Minute // Default 5 minutes
	}

	return &CachedAdapter{
		adapter:  cfg.Adapter,
		cache:    make([][]string, 0),
		ttl:      cfg.TTL,
		autoSync: cfg.AutoSync,
		lastSync: time.Now(),
	}
}

// LoadPolicy loads all policy rules from the storage
func (ca *CachedAdapter) LoadPolicy(m model.Model) error {
	ca.cacheMu.Lock()
	defer ca.cacheMu.Unlock()

	// Load from database
	if err := ca.adapter.LoadPolicy(m); err != nil {
		return err
	}

	// Update cache
	ca.cache = make([][]string, 0)
	for sec := range m {
		if sec == "p" || sec == "g" {
			for ptype, ast := range m[sec] {
				for _, rule := range ast.Policy {
					ca.cache = append(ca.cache, append([]string{ptype}, rule...))
				}
			}
		}
	}

	ca.lastSync = time.Now()
	return nil
}

// SavePolicy saves all policy rules to the storage
func (ca *CachedAdapter) SavePolicy(m model.Model) error {
	ca.syncMu.Lock()
	defer ca.syncMu.Unlock()

	var err error
	if err = ca.adapter.SavePolicy(m); err == nil {
		ca.lastSync = time.Now()
	}
	return err
}

// AddPolicy adds a policy rule to the storage
func (ca *CachedAdapter) AddPolicy(sec string, ptype string, rule []string) error {
	ca.cacheMu.Lock()
	defer ca.cacheMu.Unlock()

	// Add to database
	if err := ca.adapter.AddPolicy(sec, ptype, rule); err != nil {
		return err
	}

	// Add to cache
	ca.cache = append(ca.cache, append([]string{ptype}, rule...))

	if ca.autoSync {
		ca.lastSync = time.Now()
	}

	return nil
}

// RemovePolicy removes a policy rule from the storage
func (ca *CachedAdapter) RemovePolicy(sec string, ptype string, rule []string) error {
	ca.cacheMu.Lock()
	defer ca.cacheMu.Unlock()

	// Remove from database
	if err := ca.adapter.RemovePolicy(sec, ptype, rule); err != nil {
		return err
	}

	// Remove from cache
	for i, cachedRule := range ca.cache {
		if len(cachedRule) > 0 && cachedRule[0] == ptype {
			if ca.ruleEquals(cachedRule[1:], rule) {
				ca.cache = append(ca.cache[:i], ca.cache[i+1:]...)
				break
			}
		}
	}

	if ca.autoSync {
		ca.lastSync = time.Now()
	}

	return nil
}

// RemoveFilteredPolicy removes policy rules that match the filter from the storage
func (ca *CachedAdapter) RemoveFilteredPolicy(sec string, ptype string, fieldIndex int, fieldValues ...string) error {
	ca.cacheMu.Lock()
	defer ca.cacheMu.Unlock()

	// Remove from database
	if err := ca.adapter.RemoveFilteredPolicy(sec, ptype, fieldIndex, fieldValues...); err != nil {
		return err
	}

	// Remove from cache
	tmp := make([][]string, 0, len(ca.cache))
	for _, cachedRule := range ca.cache {
		if len(cachedRule) > 0 && cachedRule[0] == ptype {
			if !ca.filterMatch(cachedRule[1:], fieldIndex, fieldValues) {
				tmp = append(tmp, cachedRule)
			}
		} else {
			tmp = append(tmp, cachedRule)
		}
	}
	ca.cache = tmp

	if ca.autoSync {
		ca.lastSync = time.Now()
	}

	return nil
}

// IsCacheValid checks if cache is still valid based on TTL
func (ca *CachedAdapter) IsCacheValid() bool {
	ca.cacheMu.RLock()
	defer ca.cacheMu.RUnlock()

	if ca.ttl == 0 {
		return true // No expiration
	}

	return time.Since(ca.lastSync) < ca.ttl
}

// RefreshCache forces a cache refresh from database
func (ca *CachedAdapter) RefreshCache(m model.Model) error {
	return ca.LoadPolicy(m)
}

// GetCache returns the cached policies (read-only)
func (ca *CachedAdapter) GetCache() [][]string {
	ca.cacheMu.RLock()
	defer ca.cacheMu.RUnlock()

	// Return a copy to prevent external modification
	result := make([][]string, len(ca.cache))
	copy(result, ca.cache)
	return result
}

// Helper functions

func (ca *CachedAdapter) ruleEquals(rule1, rule2 []string) bool {
	if len(rule1) != len(rule2) {
		return false
	}
	for i := range rule1 {
		if rule1[i] != rule2[i] {
			return false
		}
	}
	return true
}

func (ca *CachedAdapter) filterMatch(rule []string, fieldIndex int, fieldValues []string) bool {
	if fieldIndex <= 0 || fieldIndex > len(rule) {
		return false
	}

	for i, value := range fieldValues {
		if fieldIndex+i >= len(rule) {
			return false
		}
		if value != "" && rule[fieldIndex+i] != value {
			return false
		}
	}

	return true
}

// CacheStats returns statistics about the cache
type CacheStats struct {
	Size     int
	LastSync time.Time
	TTL      time.Duration
	IsValid  bool
	AutoSync bool
}

// GetCacheStats returns cache statistics
func (ca *CachedAdapter) GetCacheStats() CacheStats {
	ca.cacheMu.RLock()
	defer ca.cacheMu.RUnlock()

	return CacheStats{
		Size:     len(ca.cache),
		LastSync: ca.lastSync,
		TTL:      ca.ttl,
		IsValid:  ca.IsCacheValid(),
		AutoSync: ca.autoSync,
	}
}
