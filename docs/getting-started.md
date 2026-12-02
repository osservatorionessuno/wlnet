# Getting started

First run wlnet in a lab on your laptop, then build a first real
network of two machines.

## 1. The lab on your laptop

The lab is three throwaway machines made of network namespaces. It
needs no root and does not touch your real network.

Requirements: Linux 5.16 or later; Go, iproute2, util-linux 2.38 or
later (`unshare`, `nsenter`, `setpriv`), uidmap (`newuidmap`), procps
(`sysctl`), `ping`, wireguard-tools, nftables and tcpdump; unprivileged
user namespaces (on Ubuntu,
`kernel.apparmor_restrict_unprivileged_userns=0`); and a subordinate uid
and gid range for your user in `/etc/subuid` and `/etc/subgid` (most
distributions create one for every user).

```
go build -o bin/lab ./e2e/cmd/lab                  # the lab's command
bin/lab doctor                                     # checks the tools and kernel features
go test -tags e2e -run 'TestE2E/wireguard/' ./e2e/  # applies the lab's network, checks it
```

`TestE2E` compiles `testdata/lab/decl.yml` (workloads of every kind and
a few flows), applies it in a lab and checks reachability, forged
sources, declared and undeclared connections, and repairs.

To look around, bring up a lab with the network applied:

```
bin/lab overlay wireguard       # the lab's network applied; prints where the compiled files are
bin/lab shell n1                # a shell on machine n1
  nft list table inet wlnet     # the identity filter and the policy
  nft list table netdev wlnet   # the owner check where packet sockets pass
  ip -6 route show proto 47     # the overlay's routes
  wg show                       # the WireGuard peers
bin/lab shell n2
  ip netns                      # the nodes' and their workloads' namespaces (one /run/netns)
bin/lab down                    # also removes the compiled files
```

## 2. A first real network

Two machines, `node1` and `node2`, reach each other over UDP, possibly
across the internet. On `node2` a database runs in Docker. On `node1` a
systemd service needs to reach it, and nothing else should.

### Prepare the machines

On both machines, install the binary and its units as described in the
[README](../README.md#install), and allow UDP port 51820 between them.
Namespaced workloads need IPv6 forwarding on their machine:

```
sysctl -w net.ipv6.conf.all.forwarding=1   # persist it in /etc/sysctl.d/
```

If a machine takes its IPv6 setup from router advertisements, also set
`accept_ra=2` on that interface. `wlnet apply up` refuses to start while
forwarding is off.

### Declare the network

One file, kept in git, describes the network. Pick a random private
/48 once:

```
python3 -c 'import secrets; b = secrets.token_bytes(5); print("fd%02x:%02x%02x:%02x%02x::/48" % tuple(b))'
```

Then write `decl.yml`:

```yaml
overlay: { prefix: "fd3c:91a7:52e4::/48", domain: wln, hosts: true }
transport: { mode: wireguard }
policy: { mode: enforce }

nodes:
  node1: { index: 1 }
  node2: { index: 2 }

workloads:
  app: { node: node1, kind: netns }                 # a systemd service
  db:  { node: node2, kind: netns, netns_from: "docker:db-holder",
         ports: { sql: 5432 } }                     # a Docker container

flows:
  - { from: app, to: [db:sql] }
```

`kind: netns` gives a workload its own network namespace with one
overlay address. `netns_from` adopts a Docker container's namespace
instead, because Docker cannot join a namespace by path.

Addresses depend only on this file:

```
wlnet hosts -d decl.yml
```

### Collect the facts

The compiler also needs what only the machines know. Copy `decl.yml` to
each machine and run, with that machine's name:

```
wlnet facts -d decl.yml -n node1 -genkey
```

This creates the WireGuard private key at `/etc/wlnet/wireguard.key`,
which never leaves the machine, and prints a fragment:

```yaml
nodes:
  node1:
    underlay: 203.0.113.11/24
    interface: eth0
    mtu: 1500
    wireguard_public_key: 2vjQ…
```

Merge both fragments into one `facts.yml`. Behind NAT, pass the address
the other machine reaches with `-underlay`; `wlnet facts` warns when the
address it found is private.

### Compile and install

On any machine that has both files:

```
wlnet compile -d decl.yml -f facts.yml -n node1 -o out/node1
wlnet compile -d decl.yml -f facts.yml -n node2 -o out/node2
```

Each output tree holds files under `etc/`. Copy each one to the root of
its machine, then on each machine run:

```
systemctl enable --now wlnet.service wlnet-watch.service
```

`wlnet.service` applies the files, identity filter first. `wlnet-watch`
repairs the machine when something undoes that work, such as a firewall
reload or a restarted container.

### Run the workloads

On `node2`, start the database. A small holder container keeps the
namespace, and the database joins the holder's:

```
docker run -d --name db-holder --network none --restart unless-stopped \
  busybox sleep infinity
docker run -d --name db --network container:db-holder \
  --restart unless-stopped -e POSTGRES_PASSWORD=… postgres
```

The watcher sees the holder start and wires it, or you can run
`wlnet apply up`. The database must listen on IPv6, which PostgreSQL's
default `listen_addresses = '*'` does.

On `node1`, the service joins `app`'s namespace by path:

```ini
# /etc/systemd/system/app.service
[Unit]
After=wlnet.service
Wants=wlnet.service

[Service]
NetworkNamespacePath=/run/netns/wln-node1.app
ExecStart=/usr/local/bin/app
```

With `hosts: true`, the names `db.wln`, `app.wln`, `node1.wln` and
`node2.wln` resolve on both machines and in their workloads.

### See it work

On each machine, `wlnet check` reports the ruleset as loaded, the peers,
the holders and the listeners, and exits 1 if anything needs attention:

```
wlnet check
```

From `app`'s namespace on `node1`, the declared connection works:

```
ip netns exec wln-node1.app nc -vz db.wln 5432      # succeeds
```

Anything undeclared is dropped, so it times out. Each drop is counted and
logged with a rate limit:

```
nc -vz -w 3 db.wln 5432                             # node1's host: dropped
ip netns exec wln-node1.app nc -vz -w 3 db.wln 22   # another port: dropped
```

The database sees the connection come from `app`'s address, and only
`app` can send from it.

### Things to know

- **The internet.** A namespace that wlnet creates has only the overlay
  route. If `app` also needs the internet, give it another network
  alongside the overlay, as [workloads](workloads.md) describes. A Docker
  holder can keep its Docker network for that: leave out `--network none`.
- **Boot order.** Services that use an overlay address should start after
  it, with `After=wlnet.service` and `Wants=wlnet.service` as above.
- **Changes.** Edit `decl.yml`, compile, copy the files and run
  `systemctl reload wlnet`. Addresses come from names, so renaming a
  workload changes its address.
- **Rootless Podman.** A rootless container is a `netns` workload with
  `user:` set to its Podman user. On systemd hosts that user should
  linger (`loginctl enable-linger`). See [workloads](workloads.md).

Next, [operations](operations.md) covers running this day to day, and
[reference](reference.md) lists every key, command and flag.
