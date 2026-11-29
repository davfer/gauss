package resolver

import (
	"context"
	"sync"
	"time"

	"github.com/davfer/guripa/authz"
)

type cacheEntry struct {
	policies  []authz.Policy
	expiresAt time.Time
}

// CachedPolicyResolver wraps an authz.PolicyResolver with a thread-safe TTL cache.
// This decouples the persistence engine from the decision engine, avoiding database trips
// on repeated authorization queries for the same subject.
type CachedPolicyResolver struct {
	underlying authz.PolicyResolver
	ttl        time.Duration
	mu         sync.RWMutex
	cache      map[string]cacheEntry
	hits       uint64
	misses     uint64
}

var _ authz.PolicyResolver = (*CachedPolicyResolver)(nil)

// NewCachedPolicyResolver creates a new CachedPolicyResolver decorator.
func NewCachedPolicyResolver(underlying authz.PolicyResolver, ttl time.Duration) *CachedPolicyResolver {
	return &CachedPolicyResolver{
		underlying: underlying,
		ttl:        ttl,
		cache:      make(map[string]cacheEntry),
	}
}

// ResolvePolicies checks the cache first; if expired or not found, delegates to the underlying resolver.
func (c *CachedPolicyResolver) ResolvePolicies(ctx context.Context, subject authz.Subject) ([]authz.Policy, error) {
	if subject == nil {
		return nil, nil
	}

	key := subject.ID()
	now := time.Now()

	// 1. Check read lock
	c.mu.RLock()
	entry, found := c.cache[key]
	if found && now.Before(entry.expiresAt) {
		c.hits++
		c.mu.RUnlock()
		return entry.policies, nil
	}
	c.mu.RUnlock()

	// 2. Fetch from underlying resolver
	policies, err := c.underlying.ResolvePolicies(ctx, subject)
	if err != nil {
		return nil, err
	}

	// 3. Cache result under write lock
	c.mu.Lock()
	c.misses++
	c.cache[key] = cacheEntry{
		policies:  policies,
		expiresAt: now.Add(c.ttl),
	}
	c.mu.Unlock()

	return policies, nil
}

// Invalidate removes a specific subject from the cache.
func (c *CachedPolicyResolver) Invalidate(subjectID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.cache, subjectID)
}

// InvalidateAll clears the entire cache.
func (c *CachedPolicyResolver) InvalidateAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache = make(map[string]cacheEntry)
}

// Stats returns the number of cache hits and misses.
func (c *CachedPolicyResolver) Stats() (hits, misses uint64) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hits, c.misses
}
