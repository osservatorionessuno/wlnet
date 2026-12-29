# Workloads

A workload is anything wlnet gives an overlay address: a service, a
container, a process. There are two kinds, and a `netns` workload gets
its namespace in one of three ways.

| declared as | the workload runs in | its identity |
|---|---|---|
| `kind: netns` | a namespace wlnet creates, joined by path | its interface |
| `kind: netns`, `netns_from` | a running Docker container's namespace, adopted | its interface |
| `kind: netns`, `user` | a namespace wlnet creates inside a rootless Podman user's user namespace | its interface and that user |
| `kind: process` | the host's network, its address bound to a Unix user | the user that sent the packet |

Prefer `netns`: nothing else can send from a namespaced workload's
address. Use `process` only for software that must share the host's
network ([threat model](threat-model.md)). Every key is in the
[reference](reference.md#workloadsname).

Whatever the kind, the application must listen on IPv6: on `::` or on
its overlay address. Many images listen on `0.0.0.0` by default, for
example through a `HOSTNAME=0.0.0.0` variable, or nginx's `listen 80;`
without `listen [::]:80;`. `wlnet check` warns that such a port listens
on IPv4 only.

## What every netns workload gets

Inside its namespace, next to whatever else is there, the workload gets
an interface `wln0` with its address and one route, to the overlay
prefix. There is no default route. The host end of the pair is
`wlnv<8 hex digits>`, and the host checks every packet arriving there:

- the source must be the workload's address (`spoof_drops`);
- the destination must be on the overlay, so the pair never reaches the
  host's own services or the internet (`outside_drops`).

Inside, a small table accepts the workload's address only through
`wln0`, so another network in the namespace cannot deliver forged
packets to it (`foreign_drops`).

A machine with netns workloads needs IPv6 forwarding
(`net.ipv6.conf.all.forwarding=1`, plus `accept_ra=2` on an underlay
interface that uses router advertisements). `apply up` refuses without
it.

### The internet

The overlay carries only traffic between workloads. For the internet,
add another network next to `wln0`, such as a Docker bridge or pasta.
What it publishes bypasses the overlay's identity and policy.

## netns: a namespace wlnet creates

```yaml
backup: { node: node2, kind: netns, ports: { http: 8080 } }
```

`apply up` creates and wires `/run/netns/wln-node2.backup`. It exists
before the workload starts and survives its restarts. The workload
joins it by path.

With systemd (242 or later):

```ini
[Unit]
After=wlnet.service
Wants=wlnet.service

[Service]
NetworkNamespacePath=/run/netns/wln-node2.backup
User=backup
ExecStart=/usr/local/bin/backup-server
```

Socket activation works with the same line in the socket unit.

With rootful Podman:

```
podman run -d --name backup --network ns:/run/netns/wln-node2.backup <image>
```

Anything that enters a namespace by path works too, such as
`ip netns exec wln-node2.backup setpriv --reuid=backup --regid=backup
--init-groups /usr/local/bin/backup-server`.

## netns_from: a Docker holder

Docker cannot start a container in a named namespace, only in another
container's (`--network container:`). So a small holder container keeps
the namespace, wlnet adopts the holder's, and the application joins the
holder:

```yaml
cms: { node: node2, kind: netns, netns_from: "docker:cms-holder", ports: { http: 80 } }
```

```
docker run -d --name cms-holder --network none --restart unless-stopped <small image> sleep infinity
docker run -d --name cms --network container:cms-holder --restart unless-stopped <application>
```

With Compose:

```yaml
services:
  cms-holder:
    image: <small image>
    command: sleep infinity
    network_mode: none
    restart: unless-stopped
  cms:
    image: <application>
    network_mode: "service:cms-holder"
    restart: unless-stopped
```

- The application restarts freely and rejoins the holder.
- A holder restart is a new namespace. `wlnet watch` sees the holder
  start and wires the new one. Containers joined to the old namespace
  must restart to follow it, which is your tooling's job.
- A holder that is not running leaves its workload unwired with a
  notice; the watcher wires it when the holder starts.
- The holder may keep a Docker network and its published ports while
  an existing service moves over ([adopting](adopting.md)). The
  end state is `network_mode: none`.
- `netns_from` can also name a running application container itself,
  which wlnet adopts without recreating it. Each restart of it is a new
  namespace, which the watcher wires as for a holder; a holder avoids
  that churn.

## netns with user: rootless Podman

```yaml
site: { node: node1, kind: netns, user: deploy, ports: { http: 3000 } }
```

`apply up` creates the namespace inside the user namespace rootless
Podman keeps for that user, held by its pause process
(`/run/user/<uid>/libpod/tmp/pause.pid`). The user's containers join
it in the user's runtime directory, under `wlnet`:

```
podman run -d --name site --network ns:$XDG_RUNTIME_DIR/wlnet/wln-node1.site <image>
```

Not `/run/netns`: a pause process older than wlnet's first apply cannot
see it. wlnet publishes the namespace in `/run/wlnet/join/<uid>`, which
only root writes, and binds that directory onto `wlnet` in the user's
runtime directory. The bind stays until the runtime directory goes, at
logout without lingering or at reboot. A pause process sees what is
published later as long as `/run` and the runtime directory are shared
mounts, as systemd makes them; `wlnet check` warns otherwise. If the
user moves the bind away, its containers lose the path, and `wlnet
check` names where it is. wlnet binds again while fewer than two binds
of the user's namespaces exist, wherever they are; beyond that, once
one is unmounted or goes with the runtime directory. Anything else at that
path, a file, a symlink or another mount, keeps the namespaces from
being bound there until it is removed, and `wlnet check` says so.

With Quadlet, in `~/.config/containers/systemd/site.container`:

```ini
[Container]
Image=<image>
Network=ns:%t/wlnet/wln-node1.site

[Service]
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
```

User units cannot wait for `wlnet.service`; `Restart=on-failure`
retries until the namespace is wired.

- The user is the workload's identity. A rootless user is root in its
  own user namespace and can enter any namespace it owns, so one user
  owns one workload per machine, whatever the kind. The compiler refuses
  two.
- The pause process must exist. Podman starts it with the user's first
  Podman command. For rootless services to start at boot with nobody
  logged in, the user must linger (`loginctl enable-linger deploy`),
  which also keeps `/run/user/<uid>` in place. Until a pause process
  exists, the workload waits unwired with a notice, and the watcher
  wires it when one appears.
- A new pause process (after a reboot or `podman system migrate`) means
  the old namespace can no longer be joined. The watcher creates it
  again within seconds. If a container is still in the old one, the old
  one is kept until that container exits, and `wlnet check` names it.
- A bogus `pause.pid` only makes that workload wait.

Podman's `ns:` mode starts no network of its own. For the internet,
attach pasta to the namespace as the user:

```
pasta --config-net --no-map-gw --outbound-if6 <public interface> \
  --userns /proc/<pause pid>/ns/user --netns $XDG_RUNTIME_DIR/wlnet/wln-node1.site
```

Without `--no-map-gw`, the gateway pasta gives the namespace leads to
the host's loopback, and the workload reaches every service listening on
`127.0.0.1` or `::1`. `--outbound-if6` binds pasta's host side to the
public interface, so traffic the container routes through pasta cannot
reach the overlay. That interface needs a global IPv6 address, or pasta
refuses it ("External interface not usable").

## process: the host's network

```yaml
proxy: { node: node1, kind: process, user: www-data, ports: { https: 8443 } }
```

The address goes on the host's `wln0` and is bound to a Unix user:
packets from it must come from that user's sockets.

- One user is one workload per machine, and never root (uid 0 is
  refused).
- Most clients do not choose a source address, so wlnet adds a routing
  rule per user that makes the kernel pick the workload's. An
  application that binds its address itself declares `source: bound`
  and gets no rule.
- Servers listen on the workload's address or on `[::]`, not on
  `0.0.0.0`, which is IPv4 only. A UDP server on `[::]` answers
  same-machine clients only if it uses `IPV6_PKTINFO` (most DNS servers
  do); otherwise bind the workload's address.
- The server must create its own socket as its user. Sockets root
  creates (systemd socket activation, a root master process with
  unprivileged workers) send their replies as root, which are
  dropped. For a low port, give the service
  `AmbientCapabilities=CAP_NET_BIND_SERVICE`.
- Keep `CAP_NET_RAW` from the service and other host processes: with
  it, a process can still send as other workloads (see the
  [threat model](threat-model.md#known-limits)).

Another user can listen on a stopped workload's address, but its replies
leave as the wrong user and are dropped, so no client hears it. `wlnet
check` reports a listener owned by the wrong user, one root created, and
one on IPv4 only.

## Multi-node workloads

```yaml
exporter: { node: "*", kind: netns, ports: { metrics: 9100 } }
```

`"*"` (every node) or a list such as `[node1, node2]` declares one
instance per node, `exporter.node1` and so on, each with its own
address. A flow to or from `exporter` covers every instance. It cannot
pin an address.

## Clients: devices outside the overlay

```yaml
clients:
  alice: { public_key: "…" }   # wg pubkey of the device's key
groups:
  ops: [alice, bob]
flows:
  - { from: ops, to: [db:sql, grafana] }
```

A client, such as a laptop, is a WireGuard peer of every node
(`transport.mode: wireguard`). Its address is `<prefix>:0::/64` plus a
hash of its name.

Declare the public key of a key made on the device (`wg genkey`), deploy
every node, then print the device's `wg-quick` configuration and fill in
its private key:

```
wlnet client -d decl.yml -f facts.yml -c alice > wlnet.conf
```

- A client reaches only what flows from it allow (in policy
  `enforce`), and the machines send it only replies and ICMPv6.
- It must reach every node's WireGuard port, at
  `nodes.<name>.endpoint`, or else at the node's underlay (not known
  with `transport.link`).
- Removing it and deploying every node revokes it.

Over a WireGuard mesh you already run (`transport.link`), wlnet does not
add the client's peer: in the tool that manages the link, add the
client's address (from `wlnet hosts -json`) to its peer on every node,
as for the nodes' `/64`s
([adopting](adopting.md#an-existing-wireguard-mesh)).
A device already peered with every node keeps its key: declare its
current public key, and print its additions with `wlnet client
-merge`.

In `from`, a group stands for each member; in `to`, for every port of
each member.

## Addresses and names

A workload's address is its node's `/64` plus an interface ID hashed
from its name. It is known before anything runs (`wlnet hosts` prints
it) and does not depend on the other workloads. Renaming a workload or
moving it to another node changes its address. A single-node workload
can pin one with `address:`.

Each node is named `<node>.<domain>`, each workload
`<workload>.<domain>`, and each instance of a multi-node workload
`<workload>.<node>.<domain>`. Clients have no name: nothing connects to
them. The names are always in `/etc/wlnet/hosts`. With
`overlay.hosts: true`, `apply up` also puts them where each kind of
workload looks, in a block between `# BEGIN wlnet` and `# END wlnet`:

- `/etc/hosts`, read by host processes, `process` workloads and units
  with `NetworkNamespacePath=`. Podman copies it into each container it
  starts, rootful or rootless.
- Each adopted Docker holder's hosts file, which every container joined
  to the holder shares. Docker rewrites it when the holder starts, and
  the watcher puts the names back.

Lines outside the block are left alone. The names stay through
`apply down`, so they resolve at boot. A tool that rewrites
`/etc/hosts` removes them until the next `apply up`; `wlnet check`
reports it.

A Podman container, or anything bind-mounting `/etc/hosts`, sees new
names only after a restart. A damaged block in `/etc/hosts` (a marker
line removed by hand) is refused until you fix it; in a holder's file,
which its containers can write, it is replaced with a notice.

With `hosts: false`, `apply up` removes a block of its own if it finds
one and otherwise leaves the files alone. Merge `/etc/wlnet/hosts` into
`/etc/hosts` yourself, or give containers `--add-host` or Compose
`extra_hosts:`.

A name says where a workload is, not that it may be reached. A
workload reaches another's declared ports only where a flow allows it,
unless policy is `log` or `off` ([reference](reference.md#flows)).
