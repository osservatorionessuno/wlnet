# Reference

Inputs, commands, and what wlnet creates on a machine. Loading is
strict: an unknown key or an out-of-range value is refused with its line.

## Declarations (`decl.yml`)

The whole network. Every address follows from this file alone.

```yaml
overlay:
  prefix: "fd3c:91a7:52e4::/48"
  domain: wln
  hosts: true
transport:
  mode: wireguard
policy:
  mode: enforce
nodes:
  node1: { index: 1 }
workloads:
  web: { node: node1, kind: netns, ports: { http: 8080 } }
  db: { node: node1, kind: netns, ports: { sql: 5432 } }
flows:
  - { from: web, to: db:sql }
```

### `overlay`

| key | | |
|---|---|---|
| `prefix` | required | a random ULA `/48` (in `fd00::/8`, not `fd00::/48`, no host bits): `printf 'fd%s:%s%s:%s%s::/48\n' $(od -An -N5 -tx1 /dev/urandom)`. Node *K* owns `<prefix>:K::/64`, address `<prefix>:K::1`; clients are in `<prefix>:0::/64`. |
| `domain` | | the names' suffix (`db.wln`); unset, bare names. Labels of `a-z0-9-` up to 63 characters, not ending in `-`; 253 in all; the last starts with a letter and is not `localhost`. Each name in hosts files, the domain included, is at most 253 characters. |
| `hosts` | | `true`: `apply up` keeps the names in `/etc/hosts` and adopted Docker holders' hosts files ([workloads](workloads.md#addresses-and-names)). Needs `domain`. Default `false`. |

### `transport`

| key | | |
|---|---|---|
| `mode` | required | `wireguard` (encrypted) or `routed` (plain IPv6 on a private network you trust) |
| `mtu` | | `0` (default): wireguard, the smallest underlay MTU minus 60 (80 if any underlay or `endpoint` is IPv6), or with `link` the smallest `link_mtu`; routed, this node's `mtu`. Else 1280 to 9000. |
| `link` | wireguard only | an existing WireGuard interface used instead of `wlnwg`, not named `wln…`. Each peer's `AllowedIPs` must carry its node's `/64`. |
| `underlay` | routed only | `private`: a private network with global IPv6 (a cloud VPC). Unset, global `underlay6` and `gateway6` are refused. |

### `policy`

| key | | |
|---|---|---|
| `mode` | | `enforce` (default): traffic no flow allows is dropped. `log`: counted, logged, let through. `off`: identity checks only. |

### `nodes.<name>`

Names: `a-z0-9-`, not starting with `-`, at most 63 characters, shared
with workloads, clients and groups. At least one node.

| key | | |
|---|---|---|
| `index` | required | 1 to 65535, unique. Every address on the node contains it. |
| `policy` | | overrides `policy.mode` on this node |
| `endpoint` | wireguard | the address and port where clients reach this node's WireGuard, when they differ from the `underlay` and `wireguard_port` the other nodes use. Unset, clients use those; with `link`, `wlnet client` needs it, except with `-merge`. |

### `workloads.<name>`

Names: as nodes', and not a node's.

| key | | |
|---|---|---|
| `node` | required | a node, a list (`[node1, node2]`), or `"*"` (every node). A list or `"*"` makes one instance per node, named `<name>.<node>`. |
| `kind` | required | `netns` or `process` ([workloads](workloads.md)) |
| `user` | process: required; netns: optional | `process`: whose sockets may send from the address. `netns`: the rootless Podman user owning the namespace. uid from the facts, not 0, one workload per uid per node. |
| `ports` | | named ports flows may reach: `{ http: 8080 }` (TCP) or `{ dns: { port: 53, proto: udp } }`. Names as nodes'. |
| `netns_from` | netns only | `docker:<container>`: adopt that container's namespace. Not with `user`. |
| `source` | process only | `bound`: the application binds its source address; no per-user rule |
| `address` | | pins the address: in the node's `/64`, interface ID ≥ `::1:0`, single-node only. Unset: the `/64` plus a hash of the name. |

Workloads sharing an address, or netns workloads whose host interface
names collide ([names](#names-on-a-machine)), are refused; rename one
or pin an address.

### `clients.<name>`

Names: as nodes', and not a node's or a workload's. Only with
`transport.mode: wireguard`
([workloads](workloads.md#clients-devices-outside-the-overlay)). With
`link`, a client's address is accepted only while its key's peer there
carries it in `AllowedIPs`; `apply up` and `wlnet check` name the
clients whose peer does not.

| key | | |
|---|---|---|
| `public_key` | required | the device's WireGuard public key, as `wg pubkey` prints it, unique among clients and nodes |

### `groups`

A map of names to lists of workloads and clients, for flows: `ops:
[alice, web]`. Names: as nodes', and not a node's, a workload's or a
client's.

### `flows`

A list of `{ from, to }`, each a name or a list of names.

`from` names workloads (every instance), clients or groups; `to` names
`workload` (all its ports), `workload:port`, or a group (all ports of
each member). Destinations must declare ports, so a client is never one.

## Facts (`facts.yml`)

What only the machines know. `wlnet facts` prints each node's part;
merge them under `nodes:`, one per declared node.

```yaml
nodes:
  node1:
    underlay: 203.0.113.11/24
    interface: eth0
    mtu: 1500
    users: { deploy: 1001 }
    wireguard_public_key: 2vjQ…
```

| key | | |
|---|---|---|
| `underlay` | required, except with `transport.link` | where peers reach this node, with prefix, either family (behind 1:1 NAT, the public one). `wlnet client` needs none for a node with an `endpoint`. |
| `interface` | routed: required | the interface carrying the underlay |
| `mtu` | | underlay MTU (default 1500) |
| `link_mtu` | | `transport.link`'s MTU (default 1420) |
| `underlay6` | routed: required | this node's underlay IPv6 address and on-link prefix, not link-local |
| `gateway6` | routed | the segment's router, for off-link peers; it must carry the routes in `provider-routes.txt` |
| `users` | | uid of each workload user |
| `wireguard_public_key` | wireguard: required | the node's public key |
| `wireguard_port` | | UDP port (default 51820) |

## Commands

### Anywhere

```
wlnet compile -d decl.yml -f facts.yml -n NODE [-o DIR] [-plan]
```

Prints one node's files, or writes them under `DIR` (`-o /`: in
place): `DIR/etc/wlnet/` and `DIR/etc/iproute2/rt_protos.d/wlnet.conf`.
`-plan` prints the plan as JSON.

```
wlnet hosts -d decl.yml [-json]
```

Every node's and workload's name and address as a hosts file, or
`-json`, which also lists clients' addresses: `{"domain", "nodes":
{node: addr}, "workloads": {workload: {node: addr}}, "clients": {client:
addr}}`.

```
wlnet client -d decl.yml -f facts.yml -c CLIENT [-merge]
```

Prints the client's `wg-quick` configuration: its address, the overlay
MTU, and every node as a peer at its `endpoint`, or else at its
`underlay` and `wireguard_port`, with a keepalive of 25 seconds. The
`PrivateKey` line is left for the device's own key. With
`transport.link`, every node needs an `endpoint`. `-merge` prints only
what a device whose configuration already has every node as a peer
adds to it: its address, and each node's `/64` in that node's peer
`AllowedIPs`; it needs `transport.link`, and the client's `public_key`
is then the key the device already uses there.

```
wlnet version
```

The release tag the binary was built from, a Go pseudo-version for an
untagged checkout (`+dirty` with local changes), or `(devel)` for a
build without version control information.

### On a node, as root

```
wlnet facts -d decl.yml -n NODE [-interface IF] [-underlay ADDR/LEN] [-key FILE] [-genkey]
```

Prints this node's facts, problems as `# warning:` comments. With
`-d /dev/stdin` it reads the declarations from standard input, so they
need not be on the machine. With `transport.link` it reads the public
key and MTU from that link and leaves the underlay out, so
`-interface`, `-underlay`, `-key` and `-genkey` do not apply (all but
`-key` are warned about).

| flag | |
|---|---|
| `-interface` | underlay interface (default: the default route's) |
| `-underlay` | the address peers reach, behind 1:1 NAT |
| `-key` | private key (default `/etc/wlnet/wireguard.key`) |
| `-genkey` | create it if missing (`facts` writes nothing else) |

```
wlnet apply [-d DIR] [-state DIR] [-run-user DIR] [-node NODE] [-retry] up|down
wlnet watch [-d DIR] [-state DIR] [-run-user DIR]
wlnet check [-d DIR] [-state DIR] [-run-user DIR]
```

`apply up` makes the node match its files; `apply down` removes what
wlnet added, except namespaces in use and hosts-file names. `watch`
re-applies when something is undone or a holder or rootless namespace
changes, and retries failed applies. `check` exits 1 if anything needs
attention ([operations](operations.md)).

| flag | |
|---|---|
| `-d` | the compiled files (default `/etc/wlnet`) |
| `-state` | apply's state and lock (default `/run/wlnet`) |
| `-run-user` | users' runtime directories: rootless Podman's pause PID, and where rootless namespaces are joined (default `/run/user`) |
| `-node` | `down`: the node, if the plan is unreadable |
| `-retry` | `up`: exit 0 on a partial failure, left for `watch` to retry |

## Names on a machine

`apply` touches nothing without one of these names.

| name | what |
|---|---|
| `wln0` | host: dummy with the node's and `process` addresses; namespace: the workload's veth end |
| `wlnwg` | WireGuard interface: a peer per other node, and per client |
| `wlnv<8 hex digits>` | host veth end, from the interface ID |
| `/run/netns/wln-<node>.<workload>` | a netns workload's namespace |
| `/run/user/<uid>/wlnet/wln-<node>.<workload>` | a rootless one's, for its user's containers and pasta: a bind of `/run/wlnet/join/<uid>` |
| `table inet wlnet` | host firewall; counters `spoof_drops`, `rpf_drops`, `outside_drops`, `entry_drops`, `policy_denied`, `client_drops` |
| `table netdev wlnet` | owner check at egress on the transport and `wlnv*`; counter `egress_drops` |
| `table netdev wlnv<hex>` | before Linux 6.17 or nft 1.1.6, the same on one veth; counter `egress_drops` |
| `table inet wlnet_ns` | in each namespace; counter `foreign_drops` |
| route protocol 47, `wlnet` | its routes and rules (`/etc/iproute2/rt_protos.d/wlnet.conf`) |
| table and rule pref 4700+*n* | a `process` workload's routing (*n*: its position on the node) |
| `# BEGIN wlnet` … `# END wlnet` | names block in hosts files |

### `/etc/wlnet`

| file | |
|---|---|
| `plan.json` | what `apply` reads |
| `wlnet.nft` | host ruleset |
| `wireguard.conf` | `wlnwg`'s configuration (0600) |
| `routes.batch` | routes; `routes-<workload>.batch` per adopted or rootless workload |
| `hosts` | every name |
| `provider-routes.txt` | routes the underlay's router must carry (routed) |
| `wireguard.key` | private key, from `facts -genkey`; never leaves |

`apply` reads `plan.json`, `wlnet.nft` and the WireGuard and route files
the plan uses; `hosts` and `provider-routes.txt` are for you, and other
files are ignored.

`/run/wlnet` holds apply's state and lock.
