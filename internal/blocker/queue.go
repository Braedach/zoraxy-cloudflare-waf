package blocker

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// The Cloudflare half of a ban runs here, behind the Zoraxy half and never in front of it. Submit bans in Zoraxy, puts a job in
// this queue and returns; one worker (RunCloudflare) makes the Cloudflare calls. So a slow, failing or hanging Cloudflare can
// neither delay a ban in Zoraxy nor stop the log reader from noticing the next scanner.
//
// The queue is on disk, so a restart does not lose a block, and a block Cloudflare did not take is retried until it does.

const (
	retryFirst    = time.Minute      // wait after the first failure; doubles up to retryMax
	retryMax      = 30 * time.Minute //
	targetTimeout = 20 * time.Second // all the calls for one address at one Cloudflare account
	maxPending    = 2000             // safety cap; the oldest waiting block is dropped first
	remindEvery   = 24 * time.Hour   // how often to repeat, during a long outage, that blocks are waiting
)

// cfJob is one address Cloudflare still has to be told about. It carries the Zoraxy outcome, so the final action line can
// describe both layers.
type cfJob struct {
	IP           string     `json:"ip"`
	Reason       string     `json:"reason"`
	Source       string     `json:"source"`
	Time         time.Time  `json:"time"`                    // when it was detected
	ZoraxyState  layerState `json:"zoraxy_state"`            //
	ZoraxyDetail string     `json:"zoraxy_detail,omitempty"` //
	ZoraxyRules  []string   `json:"zoraxy_rules,omitempty"`  // access rules that hold the ban
	Attempts     int        `json:"attempts"`                // finished attempts; 0 = never tried
	FirstResult  string     `json:"first_result,omitempty"`  // result recorded for the first attempt
	Targets      []string   `json:"targets,omitempty"`       // on a retry: only the accounts that failed (nil = all)
}

// cfQueue holds the waiting jobs, oldest first. The zero path keeps it in memory only.
type cfQueue struct {
	mu   sync.Mutex
	path string
	jobs []*cfJob
	wake chan struct{}

	// Retry state is shared by all jobs: when Cloudflare is down, one address is enough to find out whether it is back.
	backoff      time.Duration
	retryAt      time.Time
	lastReminder time.Time
}

// loadCFQueue reads path (a missing file is an empty queue). Like the ban record, an unreadable file is moved aside, never
// overwritten.
func loadCFQueue(path string) *cfQueue {
	q := &cfQueue{path: path, wake: make(chan struct{}, 1)}
	if path == "" {
		return q
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("cloudflare queue: cannot read %s: %v (starting empty)", path, err)
		}
		return q
	}
	var jobs []*cfJob
	if err := json.Unmarshal(raw, &jobs); err != nil {
		aside := fmt.Sprintf("%s.corrupt-%d", path, time.Now().Unix())
		if rerr := os.Rename(path, aside); rerr != nil {
			log.Printf("cloudflare queue: %s is corrupt (%v) and could not be moved aside: %v", path, err, rerr)
		} else {
			log.Printf("cloudflare queue: %s is corrupt (%v) - moved to %s, starting empty", path, err, aside)
		}
		return q
	}
	for _, j := range jobs {
		if j == nil {
			continue
		}
		if _, err := netip.ParseAddr(j.IP); err == nil {
			q.jobs = append(q.jobs, j)
		}
	}
	if len(q.jobs) > 0 {
		log.Printf("cloudflare queue: %d block(s) still to be sent to Cloudflare", len(q.jobs))
	}
	return q
}

// saveLocked persists the queue. A disk problem is logged and otherwise ignored: the queue still works from memory.
func (q *cfQueue) saveLocked() {
	if q.path == "" {
		return
	}
	jobs := q.jobs
	if jobs == nil {
		jobs = []*cfJob{}
	}
	raw, err := json.MarshalIndent(jobs, "", "  ")
	if err == nil {
		tmp := q.path + ".tmp"
		if err = os.WriteFile(tmp, raw, 0600); err == nil {
			err = os.Rename(tmp, q.path)
		}
	}
	if err != nil {
		log.Printf("cloudflare queue: cannot write %s: %v (kept in memory)", q.path, err)
	}
}

func (q *cfQueue) removeLocked(match func(*cfJob) bool) bool {
	for i, j := range q.jobs {
		if match(j) {
			q.jobs = append(q.jobs[:i:i], q.jobs[i+1:]...)
			return true
		}
	}
	return false
}

// add queues a job; a newer job for the same address replaces the waiting one.
func (q *cfQueue) add(j *cfJob) {
	q.mu.Lock()
	q.removeLocked(func(o *cfJob) bool { return o.IP == j.IP })
	if len(q.jobs) >= maxPending {
		log.Printf("cloudflare queue: full (%d), giving up on the oldest block, %s", maxPending, q.jobs[0].IP)
		q.jobs = q.jobs[1:]
	}
	q.jobs = append(q.jobs, j)
	q.saveLocked()
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// next returns the job to work on now (nil if none) and, when there is none, how long until a retry is due (0 = nothing waits).
// New blocks always go before retries. The job stays in the queue until finish, so a restart part-way does not lose it.
func (q *cfQueue) next(now time.Time) (*cfJob, time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.jobs) == 0 {
		return nil, 0
	}
	for _, j := range q.jobs {
		if j.Attempts == 0 {
			return j, 0
		}
	}
	if wait := q.retryAt.Sub(now); wait > 0 {
		return nil, wait
	}
	return q.jobs[0], 0
}

// finish takes the job out of the queue. If it still has to be retried, put it back at the end (retry != nil), so one address
// Cloudflare will never accept cannot hold up the others. A job replaced by a newer one meanwhile is simply forgotten.
func (q *cfQueue) finish(j, retry *cfJob) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.removeLocked(func(o *cfJob) bool { return o == j }) {
		return
	}
	if retry != nil {
		q.jobs = append(q.jobs, retry)
	}
	q.saveLocked()
}

// failed pushes the next retry further away. A new block failing while a retry is already scheduled changes nothing.
func (q *cfQueue) failed(now time.Time, reason string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.retryAt.After(now) {
		return
	}
	switch {
	case q.backoff == 0:
		q.backoff = retryFirst
	case q.backoff*2 < retryMax:
		q.backoff *= 2
	default:
		q.backoff = retryMax
	}
	q.retryAt = now.Add(q.backoff)
	if now.Sub(q.lastReminder) >= remindEvery {
		q.lastReminder = now
		log.Printf("cloudflare queue: %d block(s) waiting for Cloudflare, retrying in the background until it takes them (this line repeats at most daily). Last error: %s",
			len(q.jobs), reason)
	}
}

// worked clears the back-off, so the remaining retries follow at once.
func (q *cfQueue) worked() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.backoff, q.retryAt, q.lastReminder = 0, time.Time{}, time.Time{}
}

func (q *cfQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.jobs)
}

// RunCloudflare sends queued blocks to Cloudflare until ctx ends. Run exactly one.
func (b *Blocker) RunCloudflare(ctx context.Context) {
	for ctx.Err() == nil {
		wait, worked := b.stepCloudflare(ctx, time.Now())
		if worked {
			continue
		}
		var timer <-chan time.Time
		if wait > 0 {
			timer = time.After(wait)
		}
		select {
		case <-ctx.Done():
		case <-b.queue.wake:
		case <-timer:
		}
	}
}

// stepCloudflare handles at most one job. worked is false when nothing was due; wait is then the time to the next retry.
func (b *Blocker) stepCloudflare(ctx context.Context, now time.Time) (wait time.Duration, worked bool) {
	j, wait := b.queue.next(now)
	if j == nil {
		return wait, false
	}

	if !b.deps.GetEnabled() || b.deps.GetDryRun() {
		// Switched off, or to dry run, while this was waiting: "off" has to mean nothing more is blocked, also after it is
		// switched on again.
		log.Printf("cloudflare queue: dropped the waiting block of %s because the plugin is off or in dry run", j.IP)
		b.queue.finish(j, nil)
		return 0, true
	}
	if days := b.expiryDays(); days > 0 && now.Sub(j.Time) > time.Duration(days)*24*time.Hour {
		log.Printf("cloudflare queue: dropped the waiting block of %s, it is older than the %d-day expiry", j.IP, days)
		b.queue.finish(j, nil)
		return 0, true
	}
	if j.Attempts > 0 && len(j.ZoraxyRules) > 0 {
		held, err := b.stillBannedInZoraxy(ctx, j)
		if err != nil {
			b.queue.failed(now, "checking Zoraxy's blacklist first: "+err.Error())
			return 0, true
		}
		if !held {
			// The operator lifted the ban by hand while Cloudflare was unreachable. Blocking the address now would undo that.
			log.Printf("cloudflare queue: dropped the waiting block of %s, it is no longer in Zoraxy's blacklist", j.IP)
			b.queue.finish(j, nil)
			return 0, true
		}
	}

	b.cfMu.Lock()
	cf, failedTargets := b.blockAtCloudflare(ctx, j.IP, Candidate{IP: j.IP, Reason: j.Reason, Source: j.Source}, j.Targets)
	b.cfMu.Unlock()
	if ctx.Err() != nil {
		return 0, true // shutting down: the job stays queued
	}

	first := j.Attempts == 0
	result, detail := combine(cf, layerResult{state: j.ZoraxyState, detail: j.ZoraxyDetail})
	if first {
		if len(failedTargets) > 0 {
			detail += "; Cloudflare will be retried"
		}
		b.record(Action{Time: j.Time, IP: j.IP, Reason: j.Reason, Source: j.Source, Result: result, Detail: detail})
	}

	if len(failedTargets) > 0 {
		retry := *j
		retry.Attempts++
		retry.Targets = failedTargets
		if first {
			retry.FirstResult = result
		}
		b.queue.finish(j, &retry)
		b.queue.failed(now, cf.detail)
		return 0, true
	}

	b.queue.finish(j, nil)
	b.queue.worked()
	if !first && cf.state != layerOff {
		// "synced" completes an address that already had its action line. One that was held nowhere until now is a new block.
		a := Action{Time: now, IP: j.IP, Reason: j.Reason, Source: j.Source, Result: "synced",
			Detail: fmt.Sprintf("Cloudflare took the block on retry %d, %s after detection", j.Attempts, now.Sub(j.Time).Round(time.Second))}
		if j.FirstResult == "error" || j.FirstResult == "skipped-list-full" {
			a.Result = "blocked"
		}
		if cf.state == layerPartial { // the rest cannot be fixed by retrying: do not make it look complete
			a.Detail += "; still not covered: " + cf.detail
		}
		b.record(a)
	}
	return 0, true
}

// stillBannedInZoraxy reports whether any access rule the plugin banned the address in still lists it.
func (b *Blocker) stillBannedInZoraxy(ctx context.Context, j *cfJob) (bool, error) {
	if b.deps.NewZoraxyClient == nil {
		return false, fmt.Errorf("Zoraxy API not available")
	}
	zc, ok := b.deps.NewZoraxyClient()
	if !ok {
		return false, fmt.Errorf("Zoraxy API not available")
	}
	want, err := netip.ParseAddr(j.IP)
	if err != nil {
		return false, nil
	}
	for _, rule := range j.ZoraxyRules {
		ips, err := zc.ListBannedIPs(ctx, rule)
		if err != nil {
			return false, err
		}
		for _, s := range ips {
			if got, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && got.Unmap() == want.Unmap() {
				return true, nil
			}
		}
	}
	return false, nil
}
