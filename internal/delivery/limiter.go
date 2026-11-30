package delivery

import (
	"container/list"
	"sync"
	"time"
)

type limiterItem struct {
	key   string
	start time.Time
	count int
}

type RateLimiter struct {
	Limit   int
	mu      sync.Mutex
	order   *list.List
	entries map[string]*list.Element
}

func NewRateLimiter(limit int) *RateLimiter {
	return &RateLimiter{Limit: limit, order: list.New(), entries: map[string]*list.Element{}}
}

func (value *RateLimiter) Allow(key string) bool {
	value.mu.Lock()
	defer value.mu.Unlock()
	now := time.Now()
	if element, ok := value.entries[key]; ok {
		item := element.Value.(*limiterItem)
		if now.Sub(item.start) >= time.Minute {
			item.start, item.count = now, 0
		}
		item.count++
		value.order.MoveToBack(element)
		return item.count <= value.Limit
	}
	item := &limiterItem{key: key, start: now, count: 1}
	value.entries[key] = value.order.PushBack(item)
	if len(value.entries) > 4096 {
		oldest := value.order.Front()
		delete(value.entries, oldest.Value.(*limiterItem).key)
		value.order.Remove(oldest)
	}
	return 1 <= value.Limit
}
