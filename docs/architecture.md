# Architecture

How wlnet is built and why. To use it, start with the [README](../README.md)
and [getting started](getting-started.md). Every key, command and name is
in the [reference](reference.md), and what each layer protects against is
in the [threat model](threat-model.md).

## Goals and non-goals

wlnet is a private IPv6 network for Linux machines running a fixed set
of workloads: Docker containers, rootless Podman containers,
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

```
   anywhere (laptop, CI)                  each machine
 ┌───────────────────────┐   facts    ┌─────────────────────────────┐
 │ decl.yml   (git)      │ ◄───────── │ wlnet facts                 │
 │ facts.yml  (collected)│            │                             │
 │                       │   files    │ /etc/wlnet/                 │
 │ wlnet compile -n NODE │ ─────────► │ wlnet apply up | down       │
 │ wlnet hosts           │  (deploy)  │ wlnet watch   (always on)   │
 └───────────────────────┘            │ wlnet check   (read-only)   │
                                      └─────────────────────────────┘
```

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
Running them is covered in [operations](operations.md).

## Addresses

```
 fd3c:91a7:52e4 : 0002 : 2c2b:843e:7259:b6d2
 └── /48 prefix ┘ └─┬─┘   └─── hash of the workload's name ──┘
                machine 2's /64
```

The prefix is a random ULA `/48`. Each machine owns a `/64`, numbered by
its declared index, and is `::1` in it. A workload's address is its
machine's `/64` plus a hash of its name. Clients share subnet 0, which
no machine has, each at a hash of its name.

## What is in the kernel, per machine

| object | layer | what |
|---|---|---|
| `wlnwg`, or an existing link | transport | the WireGuard interface; each peer's AllowedIPs is its `/64`, a client's its address |
| routes, route protocol 47 | transport | other machines' `/64`s and the clients' via the transport; each local workload's address via its interface |
| `wln0` (dummy) | attachment | the machine's address and its `process` workloads' addresses |
| `wln-<node>.<workload>` | attachment | a `netns` workload's network namespace |
| `wlnv<hex>` and `wln0` | attachment | a `netns` workload's veth pair, host end and namespace end |
| rules, route protocol 47 | attachment | per-user routing that gives `process` workloads their source address |
| `table inet wlnet` | identity, policy | source and entry checks, then the flow checks |
| `table netdev wlnet` | identity | the owner check at egress on the transport and the workload veths |
| `table inet wlnet_ns` | identity | inside each namespace: its address accepted only through `wln0` |

Everything wlnet owns is named `wln…`, tagged with route protocol 47, or
lives in its own table. It never touches anything else, and `apply down`
finds it all by these markers, without a plan.

## A packet's path

### Between namespaced workloads

A `netns` workload on machine 1 opens a connection to one on machine 2,
over WireGuard.

1. The workload's namespace has one route, for the overlay prefix,
   through `wln0`.
2. Where the packet enters the host from the veth, the identity filter
   drops any source except the workload's own address.
3. The sender's policy drops the packet if no declared flow allows it.
4. WireGuard encrypts it to machine 2's key.
5. Machine 2's WireGuard accepts it only if the inner source is in
   machine 1's `/64`. The entry filter accepts traffic from the transport
   only for machine 2's own `/64`, and a reverse-path check drops sources
   that would not route back the way they came.
6. Machine 2's policy checks the flow again, and the packet is forwarded
   into the destination's veth.

Replies follow connection tracking back.

### From a process workload

A `process` workload has no namespace. It is a Unix user on the host's
network, and its address sits on the host's `wln0`.

1. The client usually does not choose a source address. A routing rule
   for its user (`uidrange`) sends overlay traffic through a table whose
   routes carry the workload's address as source.
2. The packet leaves the host's own stack, and the identity check is at
   netdev egress, the last hook before the device: an overlay source
   must belong to the uid that created the sending socket. To the same
   machine, over `lo`, the source is first rewritten to the sender's.
3. The sender's policy matches the source, destination and port; to the
   same machine, the receiving side does, after the rewrite.
4. From here the path is the same as above.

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
machine's peer carries its `/64` in AllowedIPs. Every machine and client
must be a direct peer: a hub relaying for others could forge their
addresses.

### Clients are peers of every machine

A device that is not a machine, such as a laptop, joins as a WireGuard
peer of every machine, as the machines are of each other. Each
machine's peer for it has its address as AllowedIPs, so the address is
bound to the device's key, and no machine relays for it: a relay could
send as the clients behind it. The machines' own peers are pinned to
their `/64`s, so none of them can send as a client either.

Clients share subnet 0, so one route reaches them all, and each
machine's entry filter lists every client's address beside the other
machines' `/64`s. A client is checked like any sender by the receiving
machine's policy; it has no sender side, since wlnet does not run on
it. Clients take no ports: in every policy mode, a machine sends a
client only replies and ICMPv6. The machines never start a session
toward a client, which may be behind NAT or roaming: its keepalive
keeps the session and the NAT mapping, and `wg syncconf` keeps the
endpoint it last used.

Routed mode has no key to bind an address to, so clients need
WireGuard. Over a link managed elsewhere, the operator binds each
client's address to its key there. `apply` reads the link before it
loads the filter, and accepts a client's address only while its peer
carries it, since WireGuard then pins the address to that peer even
beside a broader one, such as a hub's `::/0`.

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
a reverse proxy on a public address. Its identity is weaker: it rests on
the uid that created a socket, not on an interface of its own. An
application that binds its address itself can declare `source: bound` and
skip the routing rule. [Workloads](workloads.md) covers both tiers in
practice.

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

A packet socket hands a frame straight to a device, past every IP hook.
A second table checks at netdev egress, on the transport and the
workload veths, that a packet with a socket leaves with an overlay
source its uid owns; forwarded packets carry none, and entry has checked
them. On Ethernet it reads the frame by link-layer offset, since a raw
packet socket sets the kernel's label and header offsets as it likes,
and drops what it cannot read: 802.1ad or stacked VLAN tags and, on 6.8
or 6.12, some packet-socket frames (with `PACKET_QDISC_BYPASS`, or
shorter than 58 bytes on a VLAN device without offload).

Before Linux 6.17 or nft 1.1.6 wlnet does not name the veths by
pattern: apply loads the same check as a table of each veth's own when
it wires it. Before Linux 6.17 it also treats a chain as needing its
device: apply creates wlnet's WireGuard link first; with the transport
missing it loads the chain unhooked and fails, and the watcher
re-applies when the link is back.

AF_XDP sockets transmit past this hook, and in routed mode nothing
checks the devices below the underlay; the
[threat model](threat-model.md#known-limits) lists what that leaves.

Over `lo`, the kernel gives a packet the destination's own address as
its source. A NAT chain at postrouting rewrites a new connection's
source to its sender's, by socket owner, and a filter after it drops
what the rewrite leaves unowned. A frame injected on `lo` comes back
without a connection-tracking entry and is dropped at prerouting.

Bindings live in concatenated nftables sets, so each check is one rule
whatever the number of workloads. The identity layer has no log mode,
because policy would mean nothing without it. What it does and does not
stop is in the [threat model](threat-model.md).

### Policy on both ends

The receiving machine checks every flow into its workloads on its own,
which is sound given the identity layer. The sending machine checks every
flow out, so disallowed traffic stops before it crosses the transport. A
compromised sender can skip its own check, and the receiver still refuses.
Same-machine traffic is checked once, by the receiving side, after its
source is rewritten to its sender's: the kernel gives it the
destination's own address.

Replies and ICMPv6 are always allowed. The modes are `enforce`, `log`
(counted and logged, let through, for rollouts) and `off`. The
machine's own overlay address takes ICMPv6 only, in every mode; only
`enforce` keeps host services bound to `[::]` closed on its `process`
workloads' addresses.

### An applier, not a daemon

The ruleset stays text, rendered once and loaded with `nft -f`, which
replaces the whole table in one kernel transaction. `apply` reloads it
every time, carrying counters over, because a flushed chain keeps the
table but loses its rules. It records a digest of the table, set elements
included, so drift is visible.

The identity filter is loaded before the links are configured and before
namespaces, addresses and routes, so no overlay address exists without
it. If the table in force is gone and a reload fails, `apply` withdraws
the overlay addresses and routes rather than leave them unprotected.
systemd-networkd cannot express that ordering, which is one reason for a
separate applier.

Re-applying leaves running workloads alone: addresses, routes and rules
are synced rather than flushed, and WireGuard peers are updated with
`wg syncconf`, which keeps sessions. The applier shells out to `ip`,
`nft` and `wg`, so the rendered files stay what the kernel loads.

### The watcher: one loop decides

The likeliest way a machine loses its filter is routine maintenance: a
stock `/etc/nftables.conf` starts with `flush ruleset`, and network
managers delete routes they did not create. `wlnet watch` follows
nftables, routing, link and Docker events, and polls rootless users'
Podman namespaces. When the table's or the routing's digest differs from
what `apply` recorded, it re-applies at once.

Those sources only signal one loop, which decides and applies. No two
decisions run at once, and the shared state lives in one place: repairs
in a row, backoff, a pending retry, a withdrawal. While the overlay is
withdrawn because something keeps undoing the table, nothing brings it
back early, not a retry and not a container starting. The decisions are a
function of what was observed and the time, so they are unit tested on
their own.

The watcher keeps no plan in memory: every apply reads it from disk.
Stopping the watcher breaks nothing except drift repair.

### Names are files, not DNS

Names such as `db.wln` are compiled with everything else. A DNS server
for the overlay would reach no container unless each one's resolver
pointed at it, and systemd-resolved's routing domains reach only host
processes. Files reach every kind of workload: the host's `/etc/hosts`,
Podman's copy of it, and the hosts file of each Docker holder wlnet
adopted. With `overlay.hosts`, `apply` keeps a marked block in each. The
cost is that Podman containers see names as of their start.
[Workloads](workloads.md) covers how names reach each kind.

## Performance

In the lab, two machines on veth pairs on one CPU-bound laptop, the
identity layer and policy cost about 20 to 30 percent of throughput
against no filter, and about 35 percent of new connections per second in
routed mode. Adding 100 workloads and flows per machine changes little,
because bindings and flows live in hashed sets. Connection tracking is
the largest single cost; same-machine identity needs it, so it is always
on. Per-user routing rules are the one cost that grows linearly.
`make bench` reproduces the measurements.
