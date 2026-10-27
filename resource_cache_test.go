package vbox

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type observedContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *observedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestResourceCacheSingleflightAndClose(t *testing.T) {
	cache := newResourceCache()
	key := newCacheKey("test", "singleflight")
	var builds atomic.Int32
	var closes atomic.Int32
	started := make(chan struct{})
	unblock := make(chan struct{})
	factory := func() (cacheResource, error) {
		if builds.Add(1) == 1 {
			close(started)
			<-unblock
		}
		return cacheResource{value: "shared", close: func() error { closes.Add(1); return nil }}, nil
	}
	const workers = 8
	var wg sync.WaitGroup
	values := make(chan any, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value, _, err := cache.acquire(t.Context(), key, factory)
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			values <- value
			cache.release(key)
		}()
	}
	<-started
	close(unblock)
	wg.Wait()
	close(values)
	if builds.Load() != 1 {
		t.Fatalf("factory calls=%d, want 1", builds.Load())
	}
	for value := range values {
		if value != "shared" {
			t.Fatalf("value=%v", value)
		}
	}
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
	if closes.Load() != 1 {
		t.Fatalf("resource close calls=%d, want 1", closes.Load())
	}
}

func TestResourceCacheAcquireCancelWhileBuilding(t *testing.T) {
	cache := newResourceCache()
	defer cache.Close()
	key := newCacheKey("test", "cancel-wait")
	started := make(chan struct{})
	unblock := make(chan struct{})
	ownerDone := make(chan error, 1)
	go func() {
		_, _, err := cache.acquire(t.Context(), key, func() (cacheResource, error) {
			close(started)
			<-unblock
			return cacheResource{value: "shared"}, nil
		})
		cache.release(key)
		ownerDone <- err
	}()
	<-started

	base, cancel := context.WithCancel(t.Context())
	ctx := &observedContext{Context: base, waiting: make(chan struct{})}
	waiterDone := make(chan error, 1)
	go func() {
		_, _, err := cache.acquire(ctx, key, func() (cacheResource, error) {
			return cacheResource{value: "unexpected"}, nil
		})
		waiterDone <- err
	}()
	<-ctx.waiting // Done 只在 singleflight 的 select 中求值，证明 waiter 已到阻塞点。
	cancel()
	select {
	case err := <-waiterDone:
		if err != context.Canceled {
			t.Fatalf("waiting acquire error=%v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiting acquire did not observe cancellation")
	}
	close(unblock)
	select {
	case err := <-ownerDone:
		if err != nil {
			t.Fatalf("owner acquire: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("owner acquire did not finish")
	}
}

func TestResourceCacheCloseWakesAcquire(t *testing.T) {
	cache := newResourceCache()
	key := newCacheKey("test", "close-wait")
	started := make(chan struct{})
	unblock := make(chan struct{})
	ownerDone := make(chan error, 1)
	var closed atomic.Int32
	go func() {
		_, _, err := cache.acquire(t.Context(), key, func() (cacheResource, error) {
			close(started)
			<-unblock
			return cacheResource{value: "shared", close: func() error { closed.Add(1); return nil }}, nil
		})
		ownerDone <- err
	}()
	<-started

	ctx := &observedContext{Context: t.Context(), waiting: make(chan struct{})}
	waiterDone := make(chan error, 1)
	go func() {
		_, _, err := cache.acquire(ctx, key, func() (cacheResource, error) {
			return cacheResource{value: "unexpected"}, nil
		})
		waiterDone <- err
	}()
	<-ctx.waiting
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-waiterDone:
		if err != errClosed {
			t.Fatalf("waiting acquire error=%v, want errClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiting acquire was not awakened by Close")
	}
	close(unblock)
	select {
	case err := <-ownerDone:
		if err != errClosed {
			t.Fatalf("owner acquire error=%v, want errClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("owner acquire did not finish")
	}
	if closed.Load() != 1 {
		t.Fatalf("late factory resource close calls=%d, want 1", closed.Load())
	}
}

func TestResourceCacheDeadResourceRebuild(t *testing.T) {
	cache := newResourceCache()
	key := newCacheKey("test", "dead")
	var builds, oldCloses atomic.Int32
	factory := func() (cacheResource, error) {
		n := builds.Add(1)
		return cacheResource{
			value: n,
			dead:  func() bool { return n == 1 },
			close: func() error { oldCloses.Add(1); return nil },
		}, nil
	}
	first, _, err := cache.acquire(t.Context(), key, factory)
	if err != nil {
		t.Fatal(err)
	}
	cache.release(key)
	second, _, err := cache.acquire(t.Context(), key, factory)
	if err != nil {
		t.Fatal(err)
	}
	cache.release(key)
	if first != int32(1) || second != int32(2) || builds.Load() != 2 || oldCloses.Load() != 1 {
		t.Fatalf("first=%v second=%v builds=%d closes=%d", first, second, builds.Load(), oldCloses.Load())
	}
}

func TestResourceCacheIdleExpiry(t *testing.T) {
	cache := newResourceCache()
	cache.idleTTL = 5 * time.Millisecond
	key := newCacheKey("test", "expiry")
	var builds atomic.Int32
	factory := func() (cacheResource, error) {
		return cacheResource{value: builds.Add(1)}, nil
	}
	for i := 0; i < 2; i++ {
		if _, _, err := cache.acquire(t.Context(), key, factory); err != nil {
			t.Fatal(err)
		}
		cache.release(key)
		if i == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if builds.Load() != 2 {
		t.Fatalf("factory calls=%d, want 2 after idle expiry", builds.Load())
	}
}

func TestResourceCacheFSKeysPreserveSemantics(t *testing.T) {
	fs := FSRuleSet{Rules: []Rule{{Pattern: "/x", Effect: EffRW, Class: ClassTemp}}}
	fsBase := fsSnapshotCacheKey(fs)
	fs.Rules[0].Class = ClassBuiltin
	if got := fsSnapshotCacheKey(fs); got != fsBase {
		t.Fatal("Class must not affect fsKey")
	}
	fs.Rules[0].Level = 1
	if got := fsSnapshotCacheKey(fs); got == fsBase {
		t.Fatal("level missing from fsKey")
	}
	if fsDenyCacheKey([]string{"/a", "/b"}) == fsDenyCacheKey([]string{"/b", "/a"}) {
		t.Fatal("deny pattern order missing from key")
	}
}

func TestCloneNetRuleSetDoesNotAliasCaller(t *testing.T) {
	original := NetRuleSet{Rules: []NetRule{{HostPort: "example.com:443", Allow: true}}}
	clone := cloneNetRuleSet(original)
	original.Rules[0].HostPort = "mutated.example:443"
	if clone.Rules[0].HostPort != "example.com:443" {
		t.Fatalf("snapshot aliases caller input: %+v", clone)
	}
}

func TestResourceCacheDoesNotEvictActiveEntries(t *testing.T) {
	cache := newResourceCache()
	cache.capacity = 1
	factory := func() (cacheResource, error) { return cacheResource{value: true}, nil }
	first := newCacheKey("test", "active-a")
	second := newCacheKey("test", "active-b")
	if _, _, err := cache.acquire(t.Context(), first, factory); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cache.acquire(t.Context(), second, factory); err != nil {
		t.Fatalf("active entry blocked another acquire: %v", err)
	}
	cache.release(first)
	cache.release(second)
}

func TestDenyCoverAllCachedErrorsUseTTL(t *testing.T) {
	cache := newResourceCache()
	patterns := []string{"/*/**/x"}
	if _, cached, err := denyCoverAllCached(t.Context(), cache, patterns, nil); err == nil || cached {
		t.Fatalf("first error: cached=%v err=%v", cached, err)
	}
	if _, cached, err := denyCoverAllCached(t.Context(), cache, patterns, nil); err == nil || !cached {
		t.Fatalf("second error should hit the TTL cache: cached=%v err=%v", cached, err)
	}
}

func TestManagerCloseClosesCacheResources(t *testing.T) {
	m := NewManager()
	key := newCacheKey("test", "manager-close")
	var closed atomic.Int32
	if _, _, err := m.cache.acquire(t.Context(), key, func() (cacheResource, error) {
		return cacheResource{value: true, close: func() error { closed.Add(1); return nil }}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if closed.Load() != 1 {
		t.Fatalf("resource close calls=%d, want 1", closed.Load())
	}
}
