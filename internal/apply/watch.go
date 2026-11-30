package apply

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/osservatorionessuno/wlnet/internal/decl"
	"github.com/osservatorionessuno/wlnet/internal/plan"
)

// adopted returns the containers p adopts namespaces from.
func adopted(p *plan.Plan) []string {
	var cs []string
	for _, n := range p.Namespaces {
		if n.Runtime == decl.NetnsRuntime {
			cs = append(cs, n.Container)
		}
	}
	return cs
}

// Watch keeps the node as planned between deploys. It re-applies when:
//   - the last apply up was incomplete, until one is complete;
//   - the overlay's table differs from what apply loaded (a stock
//     nftables.service restart flushes the ruleset);
//   - a container whose namespace the plan adopts starts, since it has a
//     new namespace to wire;
//   - a rootless user's Podman user namespace appeared or changed;
//   - the overlay's routes or rules differ from what apply left.
//
// A link the overlay routes over coming back cuts a failed apply's backoff
// short. A single loop (keep) decides and applies; the event sources only
// signal it, so decisions never run concurrently and a withdrawal holds
// until that loop lifts it. The plan is read from Dir for every apply, so a
// redeploy takes effect at the next event. Watch returns once ctx is done
// and every loop has ended, after any apply under way.
func (a *Applier) Watch(ctx context.Context) error {
	s := signals{
		table:   make(chan struct{}, 1),
		routing: make(chan struct{}, 1),
		links:   make(chan struct{}, 1),
		started: make(chan string, 16),
	}
	// Routing and link events come in bursts and are debounced. Table
	// events are not: any delay is time without the filter.
	const settle = 250 * time.Millisecond
	routing, links := make(chan struct{}, 1), make(chan struct{}, 1)
	var wg sync.WaitGroup
	for _, source := range []func(){
		func() { a.follow(ctx, func() { signal(s.table) }, "nft", "monitor") },
		func() { a.follow(ctx, func() { signal(routing) }, "ip", "-6", "monitor", "route", "rule") },
		func() { settled(ctx, settle, routing, s.routing) },
		func() { a.follow(ctx, func() { signal(links) }, "ip", "monitor", "link", "address") },
		func() { settled(ctx, settle, links, s.links) },
		func() { a.watchContainers(ctx, s.started) },
	} {
		wg.Add(1)
		go func() { defer wg.Done(); source() }()
	}
	a.keep(ctx, &keeper{now: time.Now}, s)
	wg.Wait()
	return nil
}

// signals carries the event sources' wake-ups to the loop.
type signals struct {
	table, routing, links chan struct{}
	started               chan string
}

// settled forwards a signal from in to out once in has been quiet for d,
// or a second after the first signal if events never pause.
func settled(ctx context.Context, d time.Duration, in <-chan struct{}, out chan<- struct{}) {
	const latest = time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-in:
		}
		deadline := time.After(latest)
		for done := false; !done; {
			select {
			case <-ctx.Done():
				return
			case <-in:
				continue
			case <-time.After(d):
			case <-deadline:
			}
			done = true
		}
		signal(out)
	}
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

// grow returns the backoff wait after d: lo first, then doubling up to hi.
func grow(d, lo, hi time.Duration) time.Duration {
	if d == 0 {
		return lo
	}
	return min(2*d, hi)
}

// burst is how many quick repairs in a row are made at once. A stock
// nftables.service restart flushes the ruleset twice.
const burst = 3

// repairs tracks how often something the watcher puts back, the table or
// the routing, keeps being undone.
type repairs struct {
	last  time.Time
	gap   time.Duration // least time between repairs; doubles while undos continue
	quick int           // repairs in a row, each within gap of the previous
}

// undone records an undo at now. Within the burst it returns the zero time:
// repair now. Past the burst it returns when to repair and a description
// for the notice, and doubles the gap. An undo at least gap after the last
// repair resets the count.
func (r *repairs) undone(now time.Time) (time.Time, string) {
	if r.last.IsZero() || now.Sub(r.last) >= r.gap {
		r.gap, r.quick = minGap, 0
	}
	r.quick++
	if r.quick > burst {
		at, times := r.last.Add(r.gap), strconv.Itoa(r.quick)+" times within "+r.gap.String()+" of each other"
		r.gap = grow(r.gap, minGap, maxGap)
		return at, times
	}
	r.last = now
	return time.Time{}, ""
}

// trigger is what woke the loop.
type trigger int

const (
	onTable   trigger = iota // nftables changed
	onStart                  // a container started; "" means the runtime's event stream began
	onTick                   // periodic look: retries, rootless users' Podman user namespaces
	onRouting                // routes or rules changed
	onLink                   // a link or address changed
)

// observation is what the loop reads before deciding. Fields after
// incomplete are read only for the trigger named.
type observation struct {
	up         bool   // an apply up ran and no apply down since
	withdrawn  bool   // the withdrawal mark exists (see withdrawnFile)
	incomplete string // why the last apply up was incomplete, or ""
	drifted    bool   // onTable: the tables differ from what apply loaded
	adopted    bool   // onStart: the plan adopts the container
	namespaces bool   // onTick: apply up would change a planned namespace (see Stand)
	// onRouting, and onTick when a backed-off routing repair is due.
	routing bool
	// onLink: usability of each link the overlay routes over (see
	// carriers); nil if unreadable.
	carriers  map[string]bool
	transport string // onLink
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
	now   func() time.Time
	table repairs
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
	// Routing repairs back off like the table's, but past the burst they
	// wait until routingAt instead of withdrawing: a missing route already
	// stops traffic.
	routing   repairs
	routingAt time.Time
	// carriers is the last reading of the links the overlay routes over;
	// woke is when a link coming back last cut a retry short.
	carriers map[string]bool
	woke     time.Time
}

func failure(why string) bool { return why != "" && !strings.HasPrefix(why, waitingFor) }

// decide returns what to do now and the notice to log for it.
func (k *keeper) decide(now time.Time, tr trigger, o observation) (action, string) {
	if tr == onTick {
		k.ticked(now)
	}
	if !o.up {
		// Nothing to keep. Reset everything except the tick and the links'
		// baseline.
		*k = keeper{now: k.now, tick: k.tick, carriers: k.carriers}
		if tr == onLink && o.carriers != nil {
			k.carriers = o.carriers
		}
		return none, ""
	}
	if !failure(o.incomplete) {
		// Whoever cleared the failure, a failure that comes back is new.
		k.retryAt, k.wait, k.reported = time.Time{}, 0, ""
	}
	if o.withdrawn {
		if tr == onLink && o.carriers != nil {
			// Kept current while withdrawn, so a link lost and regained
			// meanwhile is seen coming back.
			k.carriers = o.carriers
		}
		if !k.until.IsZero() {
			if now.Before(k.until) {
				// Everything waits for the backoff to end, or the overlay
				// would come back without its filter while something is still
				// removing it.
				return none, ""
			}
			k.until, k.table.last = time.Time{}, now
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
		if at, times := k.table.undone(now); !at.IsZero() {
			k.until = at
			return doWithdraw, "wlnet's tables undone " + times +
				": overlay withdrawn, re-applying in " + at.Sub(now).Round(time.Second).String()
		}
		return doApply, "wlnet's tables are not what apply loaded (deleted, flushed or edited): re-applying"
	case onStart:
		if o.adopted {
			return doApply, ""
		}
	case onTick:
		if failure(o.incomplete) {
			if !now.Before(k.retryAt) {
				return doApply, ""
			}
		} else if o.namespaces {
			return doApply, "a namespace is not as planned (gone, not in its owner's user namespace, unpublished, able to stop waiting, or its veth unchecked): re-applying"
		}
		if k.routingDue(now) {
			k.routingAt = time.Time{}
			if o.routing {
				k.routing.last = now
				return doApply, "the overlay's routes and rules not what apply left, after the backoff: re-applying"
			}
		}
	case onRouting:
		if !o.routing {
			return none, ""
		}
		if !k.routingAt.IsZero() {
			return none, "" // backing off; onTick handles it when due
		}
		if at, times := k.routing.undone(now); !at.IsZero() {
			k.routingAt = at
			return none, "the overlay's routes and rules undone " + times +
				": re-applying in " + at.Sub(now).Round(time.Second).String()
		}
		return doApply, "the overlay's routes and rules not what apply left (deleted or changed by something else): re-applying"
	case onLink:
		if o.carriers == nil {
			return none, "" // keep the last good reading as the baseline
		}
		before := k.carriers
		k.carriers = o.carriers
		unhooked := strings.Contains(o.incomplete, notHooked) && o.carriers[o.transport] && !before[o.transport]
		if before != nil && usableAgain(before, o.carriers) && failure(o.incomplete) &&
			(unhooked || k.woke.IsZero() || now.Sub(k.woke) >= max(k.wait, minGap)) {
			// A failed apply most likely waited for this link, so retry now
			// rather than at the end of a backoff grown during the outage.
			// Only retryAt moves, not wait, and a flapping link wakes it at
			// most once per backoff period, so a failure only an operator can
			// clear keeps backing off; except an unhooked owner check, retried
			// each time its transport is back.
			k.retryAt, k.woke = now, now
			return doApply, "a link the overlay routes over is back: retrying now"
		}
	}
	return none, ""
}

// routingDue reports whether a backed-off routing repair is due.
func (k *keeper) routingDue(now time.Time) bool {
	return !k.routingAt.IsZero() && !now.Before(k.routingAt)
}

// applied updates the retry schedule after an apply, given the recorded
// reason before (was) and after (why, "" if complete). It returns the
// notice: each failure reason once, and the recovery once, whoever
// recorded the failure.
func (k *keeper) applied(now time.Time, was, why string) string {
	k.routingAt = time.Time{} // the apply placed the routing
	msg := ""
	switch {
	case failure(why):
		// The backoff starts from wait, not retryAt: a link wake sets
		// retryAt for a failure recorded elsewhere, with no wait to double.
		k.wait = grow(k.wait, minGap, maxGap)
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

// next returns how long until the loop should look without an event: the
// next tick, or sooner for a deadline decide acts on. It must include only
// such deadlines, or the loop would spin. While withdrawn, that is only
// until; otherwise retryAt and routingAt.
func (k *keeper) next(now time.Time) time.Duration {
	deadlines := []time.Time{k.retryAt, k.routingAt}
	if !k.until.IsZero() {
		deadlines = []time.Time{k.until}
	}
	d := k.tick.Sub(now)
	for _, t := range deadlines {
		if !t.IsZero() {
			d = min(d, t.Sub(now))
		}
	}
	return max(d, 0)
}

// keep is the loop. It waits for a trigger, observes, lets k decide, and is
// the only caller that applies or withdraws. It looks at once on start,
// since things may have changed while nothing watched.
func (a *Applier) keep(ctx context.Context, k *keeper, s signals) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	first := true
	for {
		tr, name := onTick, ""
		select {
		case <-ctx.Done():
			return
		case <-s.table:
			tr = onTable
		case <-s.routing:
			tr = onRouting
		case <-s.links:
			tr = onLink
		case name = <-s.started:
			tr = onStart
		case <-timer.C:
			if first {
				// Read the links for a baseline, so one that comes back
				// after starting during an outage is seen coming back.
				first = false
				a.step(k, onTable, "")
				a.step(k, onLink, "")
			}
		}
		a.step(k, tr, name)
		if tr == onLink {
			// On older kernels a deleted device takes its egress chain with
			// it, with no nftables event.
			a.step(k, onTable, "")
		}
		timer.Reset(k.next(k.now()))
	}
}

// step observes, decides and acts once.
func (a *Applier) step(k *keeper, tr trigger, container string) {
	// One clock reading, so observe and decide agree on what is due.
	now := k.now()
	o := observation{
		up:         a.isUp(),
		withdrawn:  a.Withdrawn(),
		incomplete: a.Incomplete(),
	}
	if tr == onLink {
		// Read even when withdrawn or down, to keep the baseline current.
		o.carriers = a.carriers()
		if p, err := a.Load(); err == nil {
			o.transport = p.Identity.TransportLink
		}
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
			o.namespaces = !failure(o.incomplete) && a.namespacesChanged()
			o.routing = k.routingDue(now) && a.routingDrifted()
		case onRouting:
			o.routing = a.routingDrifted()
		}
	}
	act, msg := k.decide(now, tr, o)
	if msg != "" {
		a.notice("watch: %s", msg)
	}
	switch act {
	case doWithdraw:
		a.withdrawNow()
	case doApply:
		if tr == onStart && container != "" {
			a.notice("watch: %s started", container)
		}
		err := a.applyFromDisk()
		if errors.Is(err, errStopped) {
			return // apply down came first
		}
		if err != nil && o.drifted {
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

// applyFromDisk loads the plan and re-applies it, recording the outcome,
// including a load failure. It returns only the load error or errStopped.
func (a *Applier) applyFromDisk() error {
	p, err := a.Load()
	if err != nil {
		a.failed(err.Error())
		return err
	}
	if err := a.reapply(p); errors.Is(err, errStopped) {
		return err
	}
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
	if node == "" {
		return
	}
	if err := os.WriteFile(a.state(withdrawnFile), nil, 0o644); err != nil {
		// Without the mark, nothing would bring the overlay back.
		a.notice("watch: not withdrawing: cannot mark it: %v", err)
		return
	}
	a.withdraw(node)
}

// routingDrifted reports whether the overlay's routes or rules differ from
// what apply last left. Unlike drifted, a read failure is not drift: ip
// failing says nothing about the routes, and re-applying would not help.
func (a *Applier) routingDrifted() bool {
	unlock, err := a.Shared()
	if err != nil {
		return false
	}
	defer unlock()
	want, err := a.recorded(routingDigest)
	if err != nil {
		return false
	}
	got, err := a.RoutingDigest()
	return err == nil && got != want
}

// carriers reports whether each link the overlay routes over is usable: up
// with a carrier and, if a route reaches a next hop over it, holding a
// global IPv6 address, since the kernel accepts a next hop only once its
// link has an address in its subnet. It does not use ip -6, which omits
// links without IPv6 addresses, such as an IPv4-only WireGuard link. It
// returns nil if the links cannot be read.
func (a *Applier) carriers() map[string]bool {
	p, err := a.Load()
	if err != nil {
		return nil
	}
	out, err := a.Run.Run("ip", "-j", "addr", "show")
	type addr struct {
		Family string `json:"family"`
		Scope  string `json:"scope"`
	}
	var links []struct {
		Name  string   `json:"ifname"`
		Flags []string `json:"flags"`
		Addrs []addr   `json:"addr_info"`
	}
	if err != nil || json.Unmarshal([]byte(orEmpty(out)), &links) != nil {
		return nil
	}
	needsAddr := carrierLinks(p)
	usable := map[string]bool{}
	for dev := range needsAddr {
		usable[dev] = false
	}
	for _, l := range links {
		needs, ours := needsAddr[l.Name]
		if !ours || !slices.Contains(l.Flags, "UP") || !slices.Contains(l.Flags, "LOWER_UP") {
			continue
		}
		addressed := slices.ContainsFunc(l.Addrs, func(ad addr) bool { return ad.Family == "inet6" && ad.Scope == "global" })
		usable[l.Name] = !needs || addressed
	}
	return usable
}

// carrierLinks returns the links the overlay's traffic leaves by, excluding
// workload interfaces, mapped to whether a route reaches a next hop over
// that link.
func carrierLinks(p *plan.Plan) map[string]bool {
	links := map[string]bool{}
	if t := p.Identity.TransportLink; t != "" && !strings.HasPrefix(t, plan.WorkloadLinkPrefix) {
		links[t] = false
	}
	for _, r := range p.Routes {
		if r.Dev != "" && !strings.HasPrefix(r.Dev, plan.WorkloadLinkPrefix) {
			links[r.Dev] = links[r.Dev] || r.Via.IsValid()
		}
	}
	return links
}

// usableAgain reports whether some link is usable now and was not before.
func usableAgain(before, now map[string]bool) bool {
	for dev, ok := range now {
		if ok && !before[dev] {
			return true
		}
	}
	return false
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
	want, err := a.recorded(rulesetDigest)
	if err != nil {
		return false
	}
	got, err := a.Digest()
	return err != nil || got != want || a.vethDrifted()
}

func (a *Applier) vethDrifted() bool {
	recorded, _ := filepath.Glob(filepath.Join(a.state(filtersDir), plan.WorkloadLinkPrefix+"*.sha256"))
	if len(recorded) == 0 {
		return false
	}
	links := a.links()
	for _, f := range recorded {
		link := strings.TrimSuffix(filepath.Base(f), ".sha256")
		if !links[link] {
			continue
		}
		want, _ := os.ReadFile(f)
		// A veth deleted meanwhile takes its chain: not drift.
		if got, err := a.vethDigest(link); (err != nil || got != string(want)) && a.ip("link", "show", link) == nil {
			return true
		}
	}
	return false
}

// namespacesChanged reports whether apply up would change a planned
// namespace (see Stand): recreate it, wire one recorded as waiting that no
// longer waits, or publish one missing from its JoinPath. It only reads.
func (a *Applier) namespacesChanged() bool {
	// Between an apply's unpublish and publish, a path would read as gone.
	unlock, err := a.Shared()
	if err != nil {
		return false
	}
	defer unlock()
	p, err := a.Load()
	if err != nil {
		return false
	}
	why := a.Incomplete()
	waiting := strings.Split(strings.TrimPrefix(why, waitingFor), ", ")
	if _, old := a.kernelBefore(6, 17); old {
		hooked, links := a.VethEgressHooks(), a.links()
		for _, n := range p.Namespaces {
			if links[n.Link] && !hooked[n.Link] {
				return true
			}
		}
	}
	for _, n := range p.Namespaces {
		if n.Runtime != "" {
			continue
		}
		s := a.Stand(n)
		s.Close()
		if s.Do == Create {
			return true
		}
		if strings.HasPrefix(why, waitingFor) && slices.Contains(waiting, n.Workload) && !s.Waits {
			return true
		}
		id := NamespaceID(filepath.Join(a.NetnsDir, n.Name))
		if s.Publishes(n) && NamespaceID(a.JoinPath(n.Name)) != id {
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
	command := strings.Join(append([]string{name}, args...), " ")
	var r restarter
	for ctx.Err() == nil {
		started := time.Now()
		cmd := exec.CommandContext(ctx, name, args...)
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			wait := r.next(0)
			a.notice("watch: %s: %v; retrying in %s", command, err, wait)
			sleep(ctx, wait)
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
		wait := r.next(time.Since(started))
		a.notice("watch: %s stopped; restarting it in %s", command, wait)
		sleep(ctx, wait)
	}
}

// restarter backs off restarting a monitor or event stream: from a second,
// doubling up to maxGap. A run longer than maxGap resets it.
type restarter struct{ wait time.Duration }

// next returns the wait after an attempt that ran for ran.
func (r *restarter) next(ran time.Duration) time.Duration {
	if ran > maxGap {
		r.wait = 0
	}
	r.wait = grow(r.wait, time.Second, maxGap)
	return r.wait
}

// watchContainers sends container start events, and "" whenever the
// runtime's event stream starts since a start may have been missed. It
// backs off while the runtime is unreachable, so a stopped daemon does not
// cause a reload loop. Each stream replays events from just before it
// starts.
func (a *Applier) watchContainers(ctx context.Context, started chan<- string) {
	tell := func(name string) bool {
		select {
		case started <- name:
			return true
		case <-ctx.Done():
			return false
		}
	}
	var r restarter
	for ctx.Err() == nil {
		if p, err := a.Load(); err != nil || len(adopted(p)) == 0 {
			sleep(ctx, maxGap)
			continue
		}
		if _, err := a.Run.Run(decl.NetnsRuntime, "info", "--format", "{{.ServerVersion}}"); err != nil {
			wait := r.next(0)
			a.notice("watch: %s not reachable, retrying in %s", decl.NetnsRuntime, wait)
			sleep(ctx, wait)
			continue
		}
		since := time.Now().Unix()
		if !tell("") {
			return
		}
		began := time.Now()
		a.events(ctx, since, tell)
		sleep(ctx, r.next(time.Since(began)))
	}
}

// events passes every container start to tell until the stream ends.
func (a *Applier) events(ctx context.Context, since int64, tell func(string) bool) {
	// Cancel before Wait, or Wait blocks on a writer nobody reads when the
	// loop stops early.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, decl.NetnsRuntime, "events", "--since", strconv.FormatInt(since, 10),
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
