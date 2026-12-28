# Operations

Running the overlay day to day. Paths, flags and names are listed in
the [reference](reference.md).

## What runs on a machine

**`wlnet.service`** is a oneshot unit. It runs `wlnet apply -retry up`
at boot once the network is online, `wlnet apply up` on
`systemctl reload wlnet`, and `wlnet apply down` on stop. A boot apply
that fails part-way is recorded for the watcher to retry, and the unit
still counts as started, so stopping it still removes the overlay. A
reload reports the failure.

**`wlnet-watch.service`** runs `wlnet watch`, which re-applies when:

- the tables `inet wlnet` and `netdev wlnet` are gone or differ from
  what apply loaded, for example after a stock `nftables.service`
  restart flushed them;
- the overlay's routes or routing rules are gone or changed, for
  example after a network manager deleted them;
- an adopted Docker holder starts, so its new namespace is wired and,
  with `overlay.hosts`, the names go back into the hosts file Docker
  rewrote;
- the last apply failed or left a workload waiting;
- a workload's namespace is gone, a rootless user's Podman user
  namespace appeared or changed, or a rootless workload's namespace is
  missing from `/run/wlnet/join/<uid>` or, with nothing in the way, not
  bound at `/run/user/<uid>/wlnet`.

The watcher reads the plan from `/etc/wlnet` each time and keeps no
state. If it stops, only the repairs stop. Both units log to the
journal, and `apply` takes a lock so they never apply at once.

## Deploying a change

Compile, place the `etc/` tree that `compile -o DIR` writes under `/`
(or compile with `-o /` on the machine), then run `systemctl reload
wlnet`. An apply is idempotent: the firewall is replaced atomically with
its counters carried over, addresses and routes are synced, and
namespaces are kept, so traffic keeps flowing.

The Ansible role in [contrib/ansible](../contrib/ansible) runs these
steps, and the facts and first start before them.

Adding or removing a client changes every node's peers, so it is a
deploy to every node. A client reaches a node only once that node has
it.

A restart (`down`, then `up`) recreates the overlay's WireGuard
interface, though a link you manage yourself is left alone. Namespaces
a process is still in are kept and wired again, and the machine pings
each peer node so they pick the new interface up at once. Clients are
not pinged: each starts a new session on its next traffic, about 15
seconds after that goes unanswered.

To bring in machines that already run services, with their firewalls,
an existing WireGuard mesh and the deploy order, see
[adopting](adopting.md).

## Is it healthy?

`wlnet check` changes nothing. It prints one line per finding, `ok`,
`note` or `WARN`, and exits 1 on any `WARN`. It looks at the firewall
tables and their set elements, the egress hook, a ping to every peer,
IPv6 forwarding, every namespace and Docker holder, rootless users'
Podman user namespaces and lingering, the names in hosts files, whether
each declared port is served on IPv6 by the right user,
systemd-networkd's settings, a failed or withdrawn apply, and other
firewalls. Other firewalls are a `note`, since whether their rules let
overlay traffic through cannot be read from them (see
[adopting](adopting.md#firewalls-already-on-the-machines)).

## What to watch

Counters in `nft list counters table inet wlnet` and
`table netdev wlnet` survive a re-apply but start from zero after a
restart, so read them as deltas. Before Linux 6.17 or nft 1.1.6, each
workload veth has its own `table netdev wlnv<hex>` and `egress_drops`,
removed at the first apply after the veth goes.

| counter | counts | normally |
|---|---|---|
| `spoof_drops` | packets from a workload, or on `lo`, with a source not its sender's; also a same-machine packet that connection tracking finds invalid, such as a stray reset | 0 |
| `egress_drops` | frames leaving with an overlay source their sender does not own, such as a packet socket's or a host user's that is no workload's, or that cannot be read (see architecture) | 0 |
| `outside_drops` | packets from a workload's interface to anything but the overlay | 0 |
| `rpf_drops` | overlay sources arriving where their replies would not leave | 0 |
| `entry_drops` | packets for overlay addresses arriving where the overlay does not enter, or for the machine's own address that are not ICMPv6 | 0, or underlay noise |
| `policy_denied` | undeclared flows (absent in policy `off`) | a missing flow, or probing |
| `client_drops` | new connections toward clients, in policy `log` or `off` (with clients only); also replies to them that another table exempts from connection tracking | 0 |

Inside each workload's namespace, `foreign_drops` in table
`inet wlnet_ns` counts packets for its address from another network of
the namespace, and should be 0:

```
ip netns exec wln-<node>.<workload> nft list counter inet wlnet_ns foreign_drops
```

Denied flows are logged at up to 10 per second with the prefix
`wlnet policy denied:`, and `UID=` for packets sent off the machine.

Every connection takes a connection-tracking entry, kept 120 s after a
TCP connection closes. On machines with many short connections, watch
`nf_conntrack_count` against `net.netfilter.nf_conntrack_max`. wlnet
never changes host-wide settings. Same-machine connections need theirs:
flushing the table (`conntrack -F`) breaks those whose server speaks
next, since a packet without an entry is not rewritten.

## When things go wrong

**The underlay link goes down.** In routed mode the kernel drops the
routes through it. The watcher puts them back within seconds of the
link and its address returning, and retries at once a failed apply
that was waiting for it.

**The firewall is flushed or edited.** The watcher puts the table back
at once, so `systemctl restart nftables` costs no traffic. After three
quick repairs in a row it backs off, from 5 seconds up to a minute.
While it waits, the machine leaves the overlay rather than run without
its filter. Only the overlay's table comes back; Docker restores its own
rules only when it restarts.

**A ruleset that does not load**, for example with a missing kernel
module. `apply` keeps the previous table if it is intact. Otherwise the
machine leaves the overlay until an apply loads.

**An apply that fails part-way**, such as a route whose next hop is not
up yet at boot. The rest is applied. The watcher retries every 5
seconds, backing off to a minute, and logs each new reason once.

**A workload that waits**, such as a stopped Docker holder or a
rootless user without a Podman user namespace yet. Only that workload
is unwired, and the watcher wires it when it can.

**systemd-networkd** deletes routes and rules it did not create
whenever it configures an interface (`networkctl reload`,
`netplan apply`). That takes `process` workloads' routing rules and, in
routed mode, the routes to other machines. The watcher puts them back,
but traffic stops until it does. On those machines, add
`/etc/systemd/networkd.conf.d/wlnet.conf`:

```ini
[Network]
ManageForeignRoutes=no
ManageForeignRoutingPolicyRules=no
```

This covers every tool's routes and rules, not only the overlay's.
`wlnet check` warns while it is missing.

## Upgrading

A `wlnet` binary refuses a plan of another format version, so upgrade
the binary and recompile together. `apply down` needs no plan, so
stopping the service always works. If the table is gone and the plan
does not load, the watcher keeps the machine off the overlay until one
does.

## Removing it

With `overlay.hosts`, first set it to `false`, deploy, and run
`wlnet apply up` to take the names out of the hosts files. Then
`systemctl disable --now wlnet-watch wlnet` runs `apply down`, which
removes the firewall table, interfaces, addresses, routes and rules,
keeping only namespaces a process is still in. Finally remove
`/etc/wlnet`, the units and the binary.
