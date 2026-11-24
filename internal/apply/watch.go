package apply

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// watchedRuntime: the only runtime whose namespaces a plan can adopt.
const watchedRuntime = "docker"

// adopted returns the containers p adopts namespaces from.
func adopted(p *plan.Plan) []string {
	var cs []string
	for _, n := range p.Namespaces {
		if n.Runtime == watchedRuntime {
			cs = append(cs, n.Container)
		}
	}
	return cs
}

// Watch keeps the node as planned between deploys, re-applying when
//   - the last apply up was incomplete (failed, or left a workload
//     waiting), until one is complete;
//   - the overlay's table no longer holds what apply loaded: another tool
//     flushed the ruleset (a stock nftables.service restart does), or the
//     table was edited;
//   - a container whose namespace the plan adopts starts: a restarted
//     container has a new namespace to wire; and
//   - a rootless user's Podman user namespace appeared or changed.
//
// One loop decides and applies (see keep); everything else only tells it
// that something happened: nftables' events, the container runtime's, and
// the time. So no two decisions ever run at once, and a withdrawal holds
// until the loop that made it says otherwise. The plan is read from Dir for
// every apply, never kept: a redeploy takes effect at the next event. Watch
// returns when ctx is done and every loop has ended, so an apply under way
// finishes first.
func (a *Applier) Watch(ctx context.Context) error {
	table := make(chan struct{}, 1)
	started := make(chan string, 16)
	var wg sync.WaitGroup
	for _, source := range []func(){
		func() { a.follow(ctx, func() { signal(table) }, "nft", "monitor") },
		func() { a.watchContainers(ctx, started) },
	} {
		wg.Add(1)
		go func() { defer wg.Done(); source() }()
	}
	a.keep(ctx, &keeper{now: time.Now}, table, started)
	wg.Wait()
	return nil
}

// signal does a non-blocking send on a one-slot channel, so a burst of
// events is one wake-up.
func signal(c chan<- struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

const minGap, maxGap = 5 * time.Second, time.Minute

// burst repairs of the table in a row are made at once: a tool that
// reloads in steps undoes the table more than once (a stock
// nftables.service restart flushes the ruleset twice).
const burst = 3

// trigger is what woke the loop.
type trigger int

const (
	onTable trigger = iota // nftables changed: the table may have drifted
	onStart                // a container started ("" for any: the runtime's stream began)
	onTick                 // the time: retries, rootless users' Podman user namespaces
)

// observation is what the loop reads before deciding. Fields after
// incomplete are read only for the trigger named.
type observation struct {
	up         bool   // an apply up ran and no apply down since
	withdrawn  bool   // the withdrawal mark exists (see withdrawnFile)
	incomplete string // why the last apply up was incomplete, or ""
	drifted    bool   // onTable: the table differs from what apply loaded
	adopted    bool   // onStart: the plan adopts the container
	owners     bool   // onTick: a rootless user's Podman user namespace changed
}

type action int

const (
	none action = iota
	doApply
	doWithdraw
)

// keeper holds the loop's state and makes its decisions without side
// effects, so it can be tested with a fake clock.
type keeper struct {
	now func() time.Time
	// The table's repairs: the last one, the least time between them
	// (doubling while something keeps undoing it), how many in a row.
	last  time.Time
	gap   time.Duration
	quick int
	// until is when this watcher's withdrawal ends; zero if it did not
	// withdraw.
	until time.Time
	// retryAt is a failed apply's next retry; wait is the current backoff.
	retryAt time.Time
	wait    time.Duration
	// reported is the failure last logged, so each is logged once.
	reported string
	// tick is the next periodic look. Events never push it back.
	tick time.Time
}

func failure(why string) bool { return why != "" && !strings.HasPrefix(why, waitingFor) }

// decide returns what to do now and the notice to log for it.
func (k *keeper) decide(now time.Time, tr trigger, o observation) (action, string) {
	if tr == onTick {
		k.ticked(now)
	}
	if !o.up {
		// Stopped, or never started: nothing to keep, and nothing kept from
		// before for when it is started again.
		*k = keeper{now: k.now, tick: k.tick}
		return none, ""
	}
	if o.withdrawn {
		if !k.until.IsZero() {
			if now.Before(k.until) {
				// Everything waits for the backoff to end, or the overlay
				// would come back without its filter while something is still
				// removing it.
				return none, ""
			}
			k.until, k.last = time.Time{}, now
			return doApply, "the backoff is over: re-applying"
		}
		// Withdrawn by a watcher that stopped before putting it back, or by
		// a failed re-apply. Retry like a failed apply: at once, then
		// backing off.
		if now.Before(k.retryAt) {
			return none, ""
		}
		msg := ""
		if k.retryAt.IsZero() {
			msg = "the overlay is withdrawn (a watcher stopped before putting it back, or putting it back failed): re-applying"
		}
		return doApply, msg
	}
	// Not withdrawn: something else, such as a deploy, may have put it back.
	k.until = time.Time{}
	switch tr {
	case onTable:
		if !o.drifted {
			return none, ""
		}
		if k.last.IsZero() || now.Sub(k.last) >= k.gap {
			k.gap, k.quick = minGap, 0
		}
		k.quick++
		if k.quick > burst {
			k.until = k.last.Add(k.gap)
			msg := "table inet " + plan.Table + " undone " + strconv.Itoa(k.quick) + " times within " +
				k.gap.String() + " of each other: overlay withdrawn, re-applying in " + k.until.Sub(now).Round(time.Second).String()
			k.gap = min(2*k.gap, maxGap)
			return doWithdraw, msg
		}
		k.last = now
		return doApply, "table inet " + plan.Table + " is not what apply loaded (deleted, flushed or edited): re-applying"
	case onStart:
		if o.adopted {
			return doApply, ""
		}
	case onTick:
		if failure(o.incomplete) {
			if !now.Before(k.retryAt) {
				return doApply, ""
			}
		} else if o.owners {
			return doApply, "a rootless user's Podman user namespace changed: re-applying"
		}
	}
	return none, ""
}

// applied updates the retry schedule after an apply, given the recorded
// reason before (was) and after (why, "" if complete). It returns the
// notice: each failure reason once, and the recovery once, whoever
// recorded the failure.
func (k *keeper) applied(now time.Time, was, why string) string {
	msg := ""
	switch {
	case failure(why):
		if k.retryAt.IsZero() {
			k.wait = minGap
		} else {
			k.wait = min(2*k.wait, maxGap)
		}
		k.retryAt = now.Add(k.wait)
		if why != k.reported {
			msg = "apply up failed, retrying " + minGap.String() + " to " + maxGap.String() +
				" apart (logged again only if this changes): " + why
		}
		k.reported = why
	default:
		if why == "" && (k.reported != "" || failure(was)) {
			msg = "apply up complete again"
		}
		k.retryAt, k.wait, k.reported = time.Time{}, 0, ""
	}
	return msg
}

// ticked schedules the next periodic look minGap after now.
func (k *keeper) ticked(now time.Time) { k.tick = now.Add(minGap) }

// next: when the loop should look again with nothing happening: at the
// next tick, sooner for a backoff or retry due.
func (k *keeper) next(now time.Time) time.Duration {
	d := k.tick.Sub(now)
	for _, t := range []time.Time{k.until, k.retryAt} {
		if !t.IsZero() {
			d = min(d, t.Sub(now))
		}
	}
	return max(d, 0)
}

// keep is the loop. It waits for a trigger, observes, lets k decide, and is
// the only caller that applies or withdraws. It looks at once on start,
// since things may have changed while nothing watched.
func (a *Applier) keep(ctx context.Context, k *keeper, table <-chan struct{}, started <-chan string) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	first := true
	for {
		tr, name := onTick, ""
		select {
		case <-ctx.Done():
			return
		case <-table:
			tr = onTable
		case name = <-started:
			tr = onStart
		case <-timer.C:
			if first {
				first = false
				a.step(k, onTable, "")
			}
		}
		a.step(k, tr, name)
		timer.Reset(k.next(k.now()))
	}
}

// step observes, decides and acts once.
func (a *Applier) step(k *keeper, tr trigger, container string) {
	o := observation{
		up:         Exists(filepath.Join(a.StateDir, "node")),
		withdrawn:  a.Withdrawn(),
		incomplete: a.Incomplete(),
	}
	if o.up && !o.withdrawn {
		switch tr {
		case onTable:
			o.drifted = a.drifted()
		case onStart:
			if p, err := a.Load(); err == nil {
				o.adopted = container == "" && len(adopted(p)) > 0 || slices.Contains(adopted(p), container)
			}
		case onTick:
			o.owners = !failure(o.incomplete) && a.ownersChanged()
		}
	}
	act, msg := k.decide(k.now(), tr, o)
	if act != none && msg != "" {
		a.notice("watch: %s", msg)
	}
	switch act {
	case doWithdraw:
		a.withdrawNow()
	case doApply:
		if tr == onStart && container != "" {
			a.notice("watch: %s started", container)
		}
		if err := a.applyFromDisk(); err != nil && o.drifted {
			// The table is gone and the plan does not load, for example
			// after a binary upgrade before the plan is recompiled. Fail
			// closed; the first apply that loads the filter lifts this.
			a.notice("watch: the plan does not load, so the table cannot be put back: overlay withdrawn until it does: %v", err)
			a.withdrawNow()
		}
		if msg := k.applied(k.now(), o.incomplete, a.Incomplete()); msg != "" {
			a.notice("watch: %s", msg)
		}
	}
}

// applyFromDisk loads the plan and applies it, if the overlay is up; the
// outcome is in the record (a plan that does not load, too, which it also
// returns.
func (a *Applier) applyFromDisk() error {
	p, err := a.Load()
	if err != nil {
		a.failed(err.Error())
		return err
	}
	_ = a.reapply(p) // recorded by apply; logged by the loop, once per reason
	return nil
}

// withdrawNow withdraws the overlay under apply's lock, if it is up. It
// writes the mark first, so a watcher that stops before putting the
// overlay back leaves the next one to do it.
func (a *Applier) withdrawNow() {
	unlock, err := a.lock()
	if err != nil {
		a.notice("watch: %v", err)
		return
	}
	defer unlock()
	node := a.Node()
	if node == "" || !Exists(filepath.Join(a.StateDir, "node")) {
		return
	}
	if err := os.WriteFile(filepath.Join(a.StateDir, withdrawnFile), nil, 0o644); err != nil {
		// Without the mark, nothing would bring the overlay back.
		a.notice("watch: not withdrawing: cannot mark it: %v", err)
		return
	}
	a.withdraw(node)
}

// drifted reports whether the table is gone or differs from what apply
// last loaded. The shared lock keeps an apply in progress from reading as
// drift. With no record yet, nothing has drifted.
func (a *Applier) drifted() bool {
	unlock, err := a.Shared()
	if err != nil {
		return false
	}
	defer unlock()
	want, err := os.ReadFile(filepath.Join(a.StateDir, "ruleset.sha256"))
	if err != nil {
		return false
	}
	got, err := a.Digest()
	return err != nil || got != strings.TrimSpace(string(want))
}

// ownersChanged: a rootless workload's namespace would change at the next
// apply up: its user has a usable Podman user namespace it is not in, and
// no process is in it any more. A few stat and ioctl calls, no apply.
func (a *Applier) ownersChanged() bool {
	p, err := a.Load()
	if err != nil {
		return false
	}
	for _, n := range p.Namespaces {
		if n.OwnerUID == 0 {
			continue
		}
		userns, current, _ := a.Owned(n)
		if userns == nil {
			continue
		}
		_ = userns.Close()
		if !current && a.InUse(n.Name) == "" {
			return true
		}
	}
	return false
}

// follow runs a monitor command and calls notify when it starts, since a
// change may have been missed, and on any output. Output is read as raw
// bytes so no line can be too long. A monitor that keeps exiting at once
// is restarted with backoff.
func (a *Applier) follow(ctx context.Context, notify func(), name string, args ...string) {
	const quiet = time.Second
	command := strings.Join(append([]string{name}, args...), " ")
	restart := quiet // doubles while the monitor keeps ending at once
	for ctx.Err() == nil {
		started := time.Now()
		cmd := exec.CommandContext(ctx, name, args...)
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			a.notice("watch: %s: %v; retrying in %s", command, err, restart)
			sleep(ctx, restart)
			restart = min(2*restart, maxGap)
			continue
		}
		notify()
		buf := make([]byte, 64<<10)
		for {
			n, err := out.Read(buf)
			if n > 0 {
				notify()
			}
			if err != nil {
				break
			}
		}
		_ = cmd.Wait()
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > maxGap {
			restart = quiet
		} else {
			restart = min(2*restart, maxGap)
		}
		a.notice("watch: %s stopped; restarting it in %s", command, restart)
		sleep(ctx, restart)
	}
}

// watchContainers sends container start events, and "" whenever the
// runtime's event stream starts since a start may have been missed. It
// backs off while the runtime is unreachable, so a stopped daemon does not
// cause a reload loop. Each stream replays events from just before it
// starts.
func (a *Applier) watchContainers(ctx context.Context, started chan<- string) {
	const minWait, maxWait = time.Second, time.Minute
	tell := func(name string) bool {
		select {
		case started <- name:
			return true
		case <-ctx.Done():
			return false
		}
	}
	wait := minWait
	for ctx.Err() == nil {
		if p, err := a.Load(); err != nil || len(adopted(p)) == 0 {
			sleep(ctx, maxWait)
			continue
		}
		if _, err := a.Run.Run(watchedRuntime, "info", "--format", "{{.ServerVersion}}"); err != nil {
			a.notice("watch: %s not reachable, retrying in %s", watchedRuntime, wait)
			sleep(ctx, wait)
			wait = min(2*wait, maxWait)
			continue
		}
		since := time.Now().Unix()
		if !tell("") {
			return
		}
		began := time.Now()
		a.events(ctx, since, tell)
		// A stream that ends at once (the daemon going away) backs off;
		// one that ran for a while starts over at once.
		if time.Since(began) > maxWait {
			wait = minWait
		} else {
			sleep(ctx, wait)
			wait = min(2*wait, maxWait)
		}
	}
}

// events passes every container start to tell until the stream ends.
func (a *Applier) events(ctx context.Context, since int64, tell func(string) bool) {
	// Cancel before Wait, or Wait blocks on a writer nobody reads when the
	// loop stops early.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, watchedRuntime, "events", "--since", strconv.FormatInt(since, 10),
		"--filter", "type=container", "--filter", "event=start", "--format", "{{.Actor.Attributes.name}}")
	out, err := cmd.StdoutPipe()
	if err != nil {
		a.notice("watch: %v", err)
		return
	}
	if err := cmd.Start(); err != nil {
		a.notice("watch: %v", err)
		return
	}
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if !tell(sc.Text()) {
			break
		}
	}
	cancel()
	_ = cmd.Wait()
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
