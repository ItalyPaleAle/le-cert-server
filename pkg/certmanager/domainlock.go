package certmanager

import (
	"context"
	"fmt"
	"sync"
)

// domainLocks holds one lock per domain, so operations on the same domain run one at a time while operations on different domains run in parallel
// The zero value is ready to use
type domainLocks struct {
	lock  sync.Mutex
	locks map[string]chan struct{}
}

// Lock acquires the lock for the domain, waiting until it's free or the context is canceled
// On success, the caller must call the returned function to release the lock
func (l *domainLocks) Lock(ctx context.Context, domain string) (unlock func(), err error) {
	// Each lock is a channel with a buffer of one: sending acquires it, and receiving releases it
	// Unlike sync.Mutex, waiting for it can be canceled with the context
	l.lock.Lock()
	if l.locks == nil {
		l.locks = make(map[string]chan struct{})
	}
	ch, ok := l.locks[domain]
	if !ok {
		ch = make(chan struct{}, 1)
		l.locks[domain] = ch
	}
	l.lock.Unlock()

	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("stopped waiting for the lock: %w", ctx.Err())
	}
}
