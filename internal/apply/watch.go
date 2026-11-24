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
//     table was edited; and
//   - a container whose namespace the plan adopts starts: a restarted
//     container has a new namespace to wire.
//
// The plan is read from Dir for every apply, never kept: a redeploy takes
// effect at the next event. Watch returns when ctx is done.
func (a *Applier) Watch(ctx context.Context) error {
	go a.watchRuleset(ctx)
	go a.retryIncomplete(ctx)
	a.watchContainers(ctx)
	return nil
}

// retryIncomplete re-applies while the last apply up was incomplete: it
// failed (a route whose next hop was not reachable yet, at boot; a table
// another tool holds; a plan that does not load), retried at once and then
// backing off from minGap to maxGap. Some of these clear by themselves,
// others once someone acts; either way the next attempt finds out, and each
// distinct reason is logged once. When the apply was complete, or waits only
// for rootless workloads, an apply would change something only once one of
// their users' Podman user namespaces did (it appeared, or was recreated by
// podman system migrate): that is checked, cheaply, every minGap while they
// wait and every maxGap otherwise, and only then applied. apply down clears
// the record, so a stopped overlay stays stopped.
func (a *Applier) retryIncomplete(ctx context.Context) {
	wait := minGap
	reported := ""
	var checked time.Time // the last owner check while complete
	for ctx.Err() == nil {
		sleep(ctx, wait)
		why := a.Incomplete()
		if why == "" || strings.HasPrefix(why, waitingFor) {
			// The record is read every minGap: a failed apply up is
			// retried at once. The owners, only every maxGap while
			// nothing waits.
			wait = minGap
			if why == "" {
				reported = ""
				if time.Since(checked) < maxGap {
					continue
				}
				checked = time.Now()
			}
			if !a.ownersChanged() {
				continue
			}
			a.notice("watch: a rootless user's Podman user namespace changed: re-applying")
		}
		was := why
		a.upAgain()
		why = a.Incomplete()
		switch {
		case why == "":
			if was != "" {
				a.notice("watch: apply up complete again")
			}
			wait, reported = minGap, ""
		case strings.HasPrefix(why, waitingFor):
			wait = minGap
		default:
			if why != reported {
				a.notice("watch: apply up failed, retrying %s to %s apart (logged again only if this changes): %s",
					minGap, maxGap, why)
				reported = why
			}
			wait = min(2*wait, maxGap)
		}
	}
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

// upAgain loads the plan and applies it; the outcome is in the record (a
// plan that does not load, too), not in the log.
func (a *Applier) upAgain() {
	p, err := a.Load()
	if err != nil {
		a.record(err.Error())
		return
	}
	_ = a.Up(p)
}

// watchRuleset follows nftables' events. Any event may be someone else's
// change to the overlay's table: at once, the table's digest is compared
// with what apply recorded, and a difference repairs it (see repair). Apply's
// own reloads match the record; other tables' changes leave the digest
// alone. Waiting before the check would leave the node with overlay
// addresses and no filter for that long.
//
// The stream is read as raw bytes, not lines: any output means "test the
// digest", and nothing in it can be too long to read. Each run of nft
// monitor has its own context, cancelled before waiting for it, so a
// stream that ends for any reason never leaves Wait blocked on a writer
// nobody reads.
func (a *Applier) watchRuleset(ctx context.Context) {
	const quiet = time.Second
	r := &repairer{a: a, gap: minGap, now: time.Now, wait: func(d time.Duration) { sleep(ctx, d) }}
	restart := quiet // doubles while nft monitor keeps ending at once
	for ctx.Err() == nil {
		started := time.Now()
		events := make(chan struct{}, 1)
		run, cancel := context.WithCancel(ctx)
		cmd := exec.CommandContext(run, "nft", "monitor")
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			cancel()
			a.notice("watch: nft monitor: %v; retrying in %s", err, restart)
			sleep(ctx, restart)
			restart = min(2*restart, maxGap)
			continue
		}
		go func() {
			buf := make([]byte, 64<<10)
			for {
				n, err := out.Read(buf)
				if n > 0 {
					select {
					case events <- struct{}{}:
					default:
					}
				}
				if err != nil {
					break
				}
			}
			close(events)
		}()
		// Tested on start too: the table may have gone while nothing watched.
		for ctx.Err() == nil {
			for drained := false; !drained; {
				select {
				case _, ok := <-events:
					drained = !ok
				default:
					drained = true
				}
			}
			if a.drifted() {
				r.repair()
			}
			if _, ok := <-events; !ok {
				break
			}
		}
		cancel()
		_ = cmd.Wait()
		if ctx.Err() != nil {
			break
		}
		// A monitor that ran for a while restarts at once; one that keeps
		// ending at once (no permission, a netlink error) backs off.
		if time.Since(started) > maxGap {
			restart = quiet
		} else {
			restart = min(2*restart, maxGap)
		}
		a.notice("watch: nft monitor stopped; restarting it in %s", restart)
		sleep(ctx, restart)
	}
}

const minGap, maxGap = 5 * time.Second, time.Minute

// repairer re-applies a table that drifted, backing off if something keeps
// undoing it.
type repairer struct {
	a     *Applier
	last  time.Time     // the last repair
	gap   time.Duration // the least time between repairs, doubling up to maxGap
	quick int           // repairs in a row, each within gap of the one before
	now   func() time.Time
	wait  func(time.Duration)
}

// burst repairs in a row are made at once: a tool that reloads in steps
// undoes the table more than once (a stock nftables.service restart
// flushes the ruleset twice).
const burst = 3

// repair re-applies at once, up to burst times in a row. Past that,
// something keeps undoing the table: the overlay is withdrawn first (no
// overlay address without its filter, as when a reload fails), and
// re-applied after the gap, which doubles. A quiet gap resets both.
func (r *repairer) repair() {
	since := r.now().Sub(r.last)
	if r.last.IsZero() || since >= r.gap {
		r.gap, r.quick = minGap, 0
	}
	r.quick++
	if r.quick > burst {
		r.a.notice("watch: table inet %s undone %d times within %s of each other: overlay withdrawn, re-applying in %s",
			plan.Table, r.quick, r.gap, r.gap-since)
		r.a.withdrawNow()
		r.wait(r.gap - since)
		r.gap = min(2*r.gap, maxGap)
	}
	r.a.notice("watch: table inet %s is not what apply loaded (deleted, flushed or edited): re-applying", plan.Table)
	r.a.upFromDisk("")
	r.last = r.now()
}

// withdrawNow withdraws the node's overlay under apply's lock.
func (a *Applier) withdrawNow() {
	unlock, err := a.lock()
	if err != nil {
		a.notice("watch: %v", err)
		return
	}
	defer unlock()
	if node := a.Node(); node != "" {
		a.withdraw(node)
	}
}

// drifted: the table is gone or differs from what apply last loaded. Read
// under the shared lock, so an apply in progress is never mistaken for
// drift. Nothing applied yet (no record) is not drift.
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

// watchContainers applies the plan whenever a container it adopts starts,
// while the plan adopts any and the runtime answers; the wait between
// attempts doubles up to a minute while it doesn't, so a stopped daemon
// never turns into a reload loop. Events since just before each apply are
// replayed, so a start during it is not missed.
func (a *Applier) watchContainers(ctx context.Context) {
	const minWait, maxWait = time.Second, time.Minute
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
		a.upFromDisk("")
		started := time.Now()
		a.events(ctx, since)
		// A stream that ends at once (the daemon going away) backs off;
		// one that ran for a while starts over at once.
		if time.Since(started) > maxWait {
			wait = minWait
		} else {
			sleep(ctx, wait)
			wait = min(2*wait, maxWait)
		}
	}
}

// upFromDisk loads the plan and applies it if container is one it adopts
// ("" for any).
func (a *Applier) upFromDisk(container string) {
	p, err := a.Load()
	if err != nil {
		a.notice("watch: %v", err)
		return
	}
	if container != "" && !slices.Contains(adopted(p), container) {
		return
	}
	if container != "" {
		a.notice("watch: %s started", container)
	}
	if err := a.Up(p); err != nil {
		a.notice("watch: apply up: %v", err)
	}
}

// events applies the plan on every container start the plan cares about,
// until the stream ends.
func (a *Applier) events(ctx context.Context, since int64) {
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
		a.upFromDisk(sc.Text())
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
