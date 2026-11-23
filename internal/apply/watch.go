package apply

import (
	"bufio"
	"context"
	"os/exec"
	"slices"
	"strconv"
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

// Watch runs Up whenever a container whose namespace the plan adopts starts:
// a restarted container has a new namespace to wire. The plan is read from
// Dir for every Up, never kept: a redeploy takes effect at the next event.
// Up runs only while the runtime answers, and the wait between attempts
// doubles up to a minute while it doesn't, so a stopped daemon never turns
// into a reload loop. Events since just before each Up are replayed, so a
// start during it is not missed. Watch returns when ctx is done.
func (a *Applier) Watch(ctx context.Context) error {
	const minWait, maxWait = time.Second, time.Minute
	wait := minWait
	for ctx.Err() == nil {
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
	return nil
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
