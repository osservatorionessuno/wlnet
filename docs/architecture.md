# Architecture

How wlnet is built and why. To use it, start with the [README](../README.md).
Every key, command and name is [listed below](#inputs-commands-and-files).

## Goals and non-goals

wlnet is a private IPv6 network for a handful of Linux machines running a
fixed set of workloads: Docker containers, rootless Podman containers,
services in network namespaces and plain processes. Every workload has
its own address, that address is its identity, and policy is a list of
flows between workloads, checked on both ends. The machine side is one
static binary that needs `ip`, `nft` and `wg`, with no dependency on a
particular service manager.

It is a compiler, not a control plane. Nodes never talk to each other
about the network, and there is no scheduler, no L7 policy, no mTLS and
no sidecars. It is not meant for workloads that churn every minute, and
it does not start or restart them.

## Four layers

```
 policy      which workloads may reach which ports        (flows)
 identity    a source address is the workload it claims   (anti-spoofing)
 attachment  how a workload gets its address              (netns | process)
 transport   machine to machine                           (wireguard | routed)
```

Each layer relies only on the one below it. The transport moves packets
between machines. Attachment puts workloads on the overlay. Identity makes
the source address of every packet trustworthy. Policy decides which
trustworthy sources may reach which destinations.

## The pieces and where they run

The declarations live in git: the prefix, the transport, the machines,
the workloads and the flows. Facts are what only the machines know:
WireGuard public keys, the uids of workload users, the underlay addresses
and interface. `wlnet facts` prints a machine's part, and the private key
never leaves the machine.

`wlnet compile` turns declarations and facts into one machine's files: a
plan (`plan.json`), an nftables table, a WireGuard peer list, route
batches and a hosts fragment. It is a pure function, so a diff of the
compiled output is a review of the change. Copying the files to machines
is the job of whatever deploy tool you already use.

On each machine, `wlnet apply up` makes the kernel match the files.
`wlnet watch` runs all the time and keeps it that way between deploys.
`wlnet check` reports what `apply` cannot see and changes nothing.

`wlnet.service` runs `apply up` at boot and on `systemctl reload wlnet`,
and `apply down` when stopped. `wlnet-watch.service` runs `watch`. Both
log to the journal, and `apply` takes a lock so they never apply at
once. `wlnet check` prints one line per finding, `ok`, `note` or `WARN`,
and exits 1 on any `WARN`. The firewall's counters (`spoof_drops`,
`rpf_drops`, `outside_drops`, `entry_drops`, `policy_denied`, and
`foreign_drops` in each namespace) stay at 0 in normal running, apart
from underlay noise in `entry_drops` and denied flows in
`policy_denied`, which are also logged with the prefix
`wlnet policy denied:`.

Everything wlnet creates is named `wln…`, tagged with route protocol 47,
or lives in its own nftables table. It never touches anything else, and
`apply down` finds it all by these markers, without a plan.

## Addresses

```
 fd3c:91a7:52e4 : 0002 : 2c2b:843e:7259:b6d2
 └── /48 prefix ┘ └─┬─┘   └─── hash of the workload's name ──┘
                machine 2's /64
```

The prefix is a random ULA `/48`. Each machine owns a `/64`, numbered by
its declared index, and is `::1` in it. A workload's address is its
machine's `/64` plus a hash of its name.

## Key decisions

### Addresses come from names and placement

There is no IPAM and no state file. The same declarations always give the
same addresses, adding or removing a workload renumbers nobody, and
addresses can be printed before any machine exists (`wlnet hosts`).

A ULA prefix does not depend on any provider and is never routed from
the internet. The machine's `/64` is part of the address on purpose:
routing needs one route per machine, and the address says where a packet
may come from, which the entry and reverse-path checks rely on. The cost
is that moving or renaming a workload changes its address. Floating
addresses would need per-workload routes and a way for machines to agree
where each workload is, which is runtime coordination.

### Two transports, and what each trusts

| mode | how a packet crosses | needs | authenticated |
|---|---|---|---|
| `wireguard` | encrypted in UDP, peer chosen by AllowedIPs | UDP between machines, IPv4 or IPv6 | yes |
| `routed` | as is, routed via the peer's underlay address | IPv6 on the underlay | no |

WireGuard accepts a decrypted packet only if its source is in the
AllowedIPs of the peer whose key decrypted it. With each peer's AllowedIPs
set to its `/64`, "this source came from that machine" is a cryptographic
fact. Routed mode has no equivalent, so it is for a private network where
the machines are the only hosts, and the compiler warns about it.

wlnet can use a WireGuard link managed by another tool. It then only
reads the link, because `wg syncconf` on a shared device would delete
peers wlnet does not know about. `apply` refuses to start until each
peer's AllowedIPs carries its `/64`. Every machine must be a direct peer:
a hub relaying for others could forge their addresses.

### Two attachment tiers

| | `netns` | `process` |
|---|---|---|
| identity rests on | the host end of the veth | the uid that created the socket |
| outgoing source | the namespace's only overlay route | a per-user routing rule, or the app binds it |
| traffic | forwarded | local |

A `netns` workload's identity is the interface its packets arrive on,
which the compiler names. Anti-spoofing is a static rule needing no
runtime facts, and nothing inside the namespace can get past it. Only the
overlay is routed through `wln0`: a runtime's own interface and published
ports stay the runtime's. There is no bridge, so even traffic between two
workloads on one machine crosses the host's policy.

A `process` workload is for what must share the host's network, such as
a reverse proxy on a public address. Its identity is weaker, because on
the same machine it rests on the uid rather than the address. An
application that binds its address itself can declare `source: bound` and
skip the routing rule.

### Docker needs a holder

Podman, containerd tools and systemd (`NetworkNamespacePath=`) can join a
namespace by path. For them, `apply up` creates the namespace and wires
it. It is a bind mount with no process in it, so it cannot crash, exists
before any runtime starts and outlives container restarts.

Docker can only join another container's namespace. So the operator runs
a small holder container, the pattern of a Kubernetes pause container or
a Nomad group, and declares `netns_from: docker:<holder>`. `apply`
attaches the holder's namespace under the same name and wires it like
any other. A restarted holder has a new namespace, which the
watcher sees on Docker's event stream and wires again.

### Rootless Podman

An unprivileged user cannot create a veth into the host, but root can
create one into a namespace the user can join. So wlnet creates a rootless
workload's network namespace inside the user's own user namespace, the
one Podman's pause process holds. The user's containers join it with
`--network ns:`, and pasta attaches alongside for internet access.

The user is the workload's identity as much as the veth, since a rootless
user can enter every network namespace it owns. The compiler refuses two
workloads with the same user on a machine. `apply` checks the pause
process the user's files point to, then works through an open handle,
never the PID again. When Podman recreates its user namespace, the
watcher notices within seconds and builds the namespace again. Nothing the
user controls can make the apply fail for the rest of the machine.

### The identity layer, and why filters inside namespaces

Linux accepts a packet for any local address on any interface, so a
neighbour on the provider's segment could send straight to a workload's
address and skip the transport. wlnet's entry rule is that traffic to the
overlay enters only through the transport, from other machines' `/64`s,
or from inside the machine. A strict reverse-path check sits in front as
an extra layer. The kernel's `rp_filter` cannot do this job: it covers
only IPv4 and checks sources, not destinations.

The same gap exists inside a namespace that also has a runtime network.
A co-tenant on a Docker bridge, or on pasta's side, could send a packet to
the workload's overlay address that never crosses the host. So `apply`
loads a small table inside every namespace it wires, accepting the
workload's address only through `wln0` and `lo`.

Bindings live in concatenated nftables sets, so each check is one rule
whatever the number of workloads. The identity layer has no log mode,
because policy would mean nothing without it. It does not stop a process
with `CAP_NET_RAW` on the machine, which can forge packets as its
workloads.

### Policy on both ends

The receiving machine checks every flow into its workloads on its own,
which is sound given the identity layer. The sending machine checks every
flow out, so disallowed traffic stops before it crosses the transport. A
compromised sender can skip its own check, and the receiver still refuses.
Same-machine traffic between process workloads is checked once, by uid,
because the kernel gives it the destination's own address as source.

Replies and ICMPv6 are always allowed. The modes are `enforce`, `log`
(counted and logged, let through, for rollouts) and `off`. Only `enforce`
keeps host services bound to `[::]` closed on the machine's overlay
addresses.

### An applier, not a daemon

The ruleset stays text, rendered once and loaded with `nft -f`, which
replaces the whole table in one kernel transaction. `apply` reloads it
every time, carrying counters over, because a flushed chain keeps the
table but loses its rules. It records a digest of the table, set elements
included, so drift is visible.

The identity filter is loaded before links, namespaces, addresses and
routes, so no overlay address exists without it. If the table in force is
gone and a reload fails, `apply` withdraws the overlay addresses and
routes rather than leave them unprotected. systemd-networkd cannot
express that ordering, which is one reason for a separate applier.

Re-applying leaves running workloads alone: addresses are synced rather
than flushed, and WireGuard peers are updated with `wg syncconf`, which
keeps sessions. The applier shells out to `ip`, `nft` and `wg`, so the
rendered files stay what the kernel loads.

### The watcher: one loop decides

The likeliest way a machine loses its filter is routine maintenance: a
stock `/etc/nftables.conf` starts with `flush ruleset`. `wlnet watch`
follows nftables and Docker events, and polls rootless users' Podman
namespaces. When the table's digest differs from what `apply` recorded,
it re-applies at once.

Those sources only signal one loop, which decides and applies. No two
decisions run at once, and the shared state lives in one place: repairs
in a row, backoff, a pending retry, a withdrawal. While the overlay is
withdrawn because something keeps undoing the table, nothing brings it
back early, not a retry and not a container starting. The decisions are a
function of what was observed and the time, so they are unit tested on
their own.

The watcher keeps no plan in memory: every apply reads it from disk.
Stopping the watcher breaks nothing except drift repair. It does not
watch routes and rules. A network manager that reconfigures a link it
manages, such as systemd-networkd, may delete them, so configure it to
leave foreign routes alone, or run `apply up` again after it acts.

### Host firewalls

In nftables an `accept` ends a packet's walk through one base chain only,
and a `drop` in any other table on the same hook is final. So ufw,
firewalld and Docker's IPv6 rules can drop overlay traffic whatever
wlnet's table allows: WireGuard's UDP port and traffic arriving on the
transport link at input, and traffic to and from namespaced workloads at
forward. wlnet never touches another tool's rules. The operator allows
these paths once, in that tool's configuration: the overlay's UDP port,
input on the transport link (routed mode: the overlay prefix on the
underlay interface), and forwarding between the transport link and
`wlnv+`, both ways, and among `wlnv+`. Allowing them wholesale is safe,
because the overlay's own filter checks identity and policy on the same
paths. `wlnet check` reports other firewall chains that can drop
overlay traffic.

### Names are files, not DNS

Names such as `db.wln` are compiled with everything else into a hosts
fragment, and `apply` does not install it. `/etc/hosts` belongs to the
host's configuration, and containers get their own from their runtime:
neither a `--network none` holder nor Docker's embedded DNS knows overlay
names. So names reach containers through the runtime (`--add-host`,
Compose `extra_hosts:`), or applications are configured with addresses
from `wlnet hosts -json`.

## Performance

In the lab, two machines on veth pairs on one CPU-bound laptop, the
identity layer and policy cost about 20 to 30 percent of throughput
against no filter, and about 35 percent of new connections per second in
routed mode. Adding 100 workloads and flows per machine changes little,
because bindings and flows live in hashed sets. Connection tracking is
the largest single cost, so only policy turns it on. Per-user routing
rules are the one cost that grows linearly. `lab/bench.sh` reproduces the
measurements.

There is no nftables flowtable. In routed mode it makes forwarded
traffic faster than no filter at all, but with WireGuard it costs about
14 more points of throughput. It helps only namespaced workloads, must
list every veth, including those created after the ruleset loads, and
its offloaded packets bypass wlnet's counters and chains.

## Inputs, commands and files

Loading is strict: an unknown key or an out-of-range value is refused
with its line.

### Declarations (`decl.yml`)

| key | |
|---|---|
| `overlay.prefix` | required: a random ULA `/48`. Node *K* owns `<prefix>:K::/64` and is `<prefix>:K::1`. |
| `overlay.domain` | the suffix of the names in the hosts file (`db.wln`) |
| `transport.mode` | required: `wireguard` or `routed` |
| `transport.mtu` | `0` (default) derives it from the underlay; else 1280 to 9000 |
| `transport.link` | wireguard: an existing WireGuard interface to use instead of `wlnwg` |
| `transport.underlay` | routed: `private` for a private network with global IPv6 |
| `policy.mode` | `enforce` (default), `log` or `off` |
| `nodes.<name>.index` | required: 1 to 65535, unique |
| `nodes.<name>.policy` | overrides `policy.mode` on this node |
| `workloads.<name>.node` | required: a node, a list of nodes or `"*"`, one instance per node, `<name>.<node>` |
| `workloads.<name>.kind` | required: `netns` or `process` |
| `workloads.<name>.user` | `process`: required, the socket owner; `netns`: the rootless Podman user |
| `workloads.<name>.ports` | named ports: `{ http: 8080 }` (TCP) or `{ dns: { port: 53, proto: udp } }` |
| `workloads.<name>.netns_from` | `docker:<container>`: adopt that container's namespace |
| `workloads.<name>.source` | `process`: `bound` if the application binds its address itself |
| `workloads.<name>.address` | pins a single-node workload's address in its node's `/64` |
| `flows` | a list of `{ from, to }`: `from` names workloads, `to` names `workload` (all its ports) or `workload:port` |

Node and workload names share one namespace of `a-z0-9-`.

### Facts (`facts.yml`)

Per node, under `nodes:`, merged from each machine's `wlnet facts`:
`underlay` (where peers reach it, the public address behind 1:1 NAT),
`interface`, `mtu`, `link_mtu`, in routed mode `underlay6` and
`gateway6`, `users` (uid of each workload user),
`wireguard_public_key` and `wireguard_port` (default 51820).

### Commands

```
wlnet compile -d decl.yml -f facts.yml -n NODE [-o DIR] [-plan]
wlnet hosts -d decl.yml [-json]
wlnet facts -d decl.yml -n NODE [-interface IF] [-underlay ADDR/LEN] [-key FILE] [-genkey]
wlnet apply [-d DIR] [-state DIR] [-run-user DIR] [-node NODE] [-retry] up|down
wlnet watch [-d DIR] [-state DIR] [-run-user DIR]
wlnet check [-d DIR] [-state DIR] [-run-user DIR]
```

`compile` and `hosts` run anywhere; the others run on a node as root.
`-d` is the compiled files (default `/etc/wlnet`), `-state` apply's
state and lock (default `/run/wlnet`). `facts -genkey` creates the
private key if it is missing, and writes nothing else. `apply -retry up`
exits 0 on a partial failure, left for `watch` to retry.

### Files and names on a machine

`/etc/wlnet` holds `plan.json`, the ruleset `wlnet.nft`,
`wireguard.conf`, the route batches, the hosts fragment `hosts`,
`provider-routes.txt` in routed mode, and `wireguard.key`, which never
leaves the machine. Namespaces are at `/run/netns/wln-<node>.<workload>`,
and a rootless workload's also at
`/run/wlnet/netns/wln-<node>.<workload>`. The interfaces are `wln0`,
`wlnwg` and the host veth ends `wlnv<8 hex digits>`. Routes and rules
carry route protocol 47, a `process` workload's routing uses table and rule
preference 4700+*n*, and the firewall is `table inet wlnet` on the host
and `table inet wlnet_ns` in each namespace.

## Related projects

No other project combines a compiled design without a control plane
with per-workload identity across Docker, rootless containers and plain
processes. The closest relatives:

- [Uncloud](https://uncloud.run) has almost the same transport, a
  WireGuard interface and a subnet per machine, but spreads its
  configuration through a distributed database at runtime, runs only
  Docker and has no per-workload policy.
- [innernet](https://github.com/tonarino/innernet) controls access by
  address range, but per machine or person, from a server, with no
  containers.
- [Flannel](https://github.com/flannel-io/flannel) outside Kubernetes
  needs etcd, and
  [Docker's overlay networks](https://docs.docker.com/engine/network/drivers/overlay/)
  need a swarm. Neither has policy.
- Netmaker, NetBird, Tailscale and Nebula build WireGuard meshes with
  access lists, managed by a control plane. Containers join through a
  routing peer, so identity is per stack.
- [Nomad](https://developer.hashicorp.com/nomad/docs/networking) keeps a
  group's namespace in a placeholder container, as Kubernetes does for a
  pod.

wlnet takes Uncloud's address plan, with an IPv6 `/64` per machine
instead of an IPv4 `/24`, innernet's address ranges as access-control
primitives, the holder namespace of Kubernetes and Nomad, and Calico's
point-to-point veths with a link-local next hop.
