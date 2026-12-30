package blocker

import (
	"fmt"
	"sort"
	"time"
)

// An address that can never be blocked (private, loopback or one of Cloudflare's own) is not remembered as handled, so a local
// device that keeps asking for a probe path used to add one action per request, thousands an hour, and pushed the real bans out
// of the history. Now the first skip of an address is recorded at once, the repeats are counted, and the count is recorded once an
// hour for as long as it goes on.
const (
	skipEvery = time.Hour
	maxSkips  = 50 // addresses counted one by one; an invented X-Forwarded-For must not bring the flood back or fill the memory
	skipRest  = "other addresses"
	skipWhy   = "not a public, non-Cloudflare address"
)

type skipped struct {
	last  Action // the latest one, for its reason and source
	since time.Time
	count int // since then, not yet recorded
}

// skipInvalid records or counts one candidate that can never be blocked.
func (b *Blocker) skipInvalid(a Action) {
	b.FlushSkipped(a.Time)
	a.Result = "skipped-invalid-ip"

	b.mu.Lock()
	key := a.IP
	if _, known := b.skips[key]; !known && len(b.skips) >= maxSkips {
		key = skipRest
	}
	if s := b.skips[key]; s != nil {
		s.count++
		s.last = a
		b.mu.Unlock()
		return
	}
	b.skips[key] = &skipped{last: a, since: a.Time}
	b.mu.Unlock()

	a.Detail = skipWhy + "; repeats are counted and recorded once an hour"
	if key == skipRest {
		a.Detail = fmt.Sprintf("%s; more than %d such addresses lately, the others are counted together", skipWhy, maxSkips)
	}
	b.record(a)
}

// FlushSkipped records the counts that are an hour old and forgets the addresses that have gone quiet.
func (b *Blocker) FlushSkipped(now time.Time) {
	var due []Action
	b.mu.Lock()
	for key, s := range b.skips {
		if now.Sub(s.since) < skipEvery {
			continue
		}
		if s.count == 0 {
			delete(b.skips, key)
			continue
		}
		a := s.last
		a.IP, a.Time = key, now
		a.Detail = fmt.Sprintf("%d more since %s; %s", s.count, s.since.Format("2006-01-02 15:04"), skipWhy)
		due = append(due, a)
		s.since, s.count = now, 0
	}
	b.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].IP < due[j].IP })
	for _, a := range due {
		b.record(a)
	}
}
