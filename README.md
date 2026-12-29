# wlnet

wlnet gives the workloads on your Linux machines a private IPv6 network.
Every workload gets its own address, bound to it, and only the
connections you declare get through. It works for containers
(Docker, rootless Podman) and plain services, with no orchestrator or
control plane. The network is declared in files kept in git and compiled
into plain configuration that each machine applies.

## What you get

- **An address and a name per workload**, known from the declarations
  before anything is installed (`wlnet hosts`).
- **Source addresses bound to workloads.** Each machine drops what its
  workloads send from an address that is not theirs.
- **Policy as a list of flows**, checked by the sending machine and again
  by the receiving one. Anything not declared is refused.
- **WireGuard or plain routing** between machines, including over a
  WireGuard mesh you already run.
- **Clients**, such as people's laptops, as WireGuard peers of every
  machine, reaching only the flows declared from them when policy is
  enforced.
- **No server or protocol between machines.** A small watcher on each
  machine puts the network back when something removes it.

## What it is not

It is not an orchestrator: it does not start, place or restart
workloads. It is not a way to the internet, which workloads reach as they
already do. The overlay is IPv6 only, so applications must listen and
connect over IPv6.

## Example

The declarations for the whole network:

```yaml
overlay: { prefix: "fdca:cf60:e073::/48", domain: wln, hosts: true }
transport: { mode: wireguard }
policy: { mode: enforce }

nodes:
  node1: { index: 1 }
  node2: { index: 2 }

workloads:
  site:   { node: node1, kind: netns, user: deploy,  # rootless Podman
            ports: { http: 3000 } }
  db:     { node: node2, kind: netns,                # Docker
            netns_from: "docker:db-holder", ports: { sql: 5432 } }
  backup: { node: node2, kind: netns }               # a systemd service

clients:
  alice: { public_key: "…" }                         # a laptop

flows:
  - { from: site, to: [db:sql] }
  - { from: backup, to: [db:sql] }
  - { from: alice, to: [site] }
```

Each machine reports its underlay address, WireGuard key and workload
uids with `wlnet facts`. Merge those into `facts.yml`, then on each
machine:

```
wlnet compile -d decl.yml -f facts.yml -n node2 -o /   # writes /etc/wlnet
systemctl start wlnet                                   # runs wlnet apply up
```

Now `site` and `backup` can reach `db` on port 5432, alice's laptop
can reach `site`, and nothing else gets through. The Podman container
joins with `--network ns:$XDG_RUNTIME_DIR/wlnet/wln-node1.site`, the
database with `--network container:db-holder`, and the service with
`NetworkNamespacePath=/run/netns/wln-node2.backup`. `wlnet client -d
decl.yml -f facts.yml -c alice` prints the laptop's `wg-quick`
configuration.

## Status

wlnet is experimental, and its formats and commands may change.

Everything described here is covered by the unit tests and the
end-to-end suites under [Development](#development), which run in CI:
both transports, the identity filter, policy, every workload kind, the
watcher and names.

Known limits:

- Workloads on the host's network (`kind: process`) have weaker
  guarantees than those with a namespace of their own.
- The WireGuard mesh is full, which suits tens of machines.
- Renaming or moving a workload changes its address.
- Clients need WireGuard mode on wlnet's own link, and reach workloads
  only on machines they reach directly.

Planned next: an optional nftables flowtable, and `.deb` and `.rpm`
packages. See the [threat model](docs/threat-model.md) for the limits in
detail.

## Install

Each machine needs Linux 5.16 or later, nftables, iproute2 and, for
WireGuard, wireguard-tools. Build with Go 1.26 or later:

```
go build -o wlnet ./cmd/wlnet
install -m 0755 wlnet /usr/bin/wlnet
install -m 0644 dist/systemd/*.service /etc/systemd/system/
systemctl enable wlnet.service wlnet-watch.service
```

Your deployment tool places the compiled files under `/etc/wlnet` and
`/etc/iproute2/rt_protos.d`, and `systemctl reload wlnet` applies them.
[contrib/ansible](contrib/ansible) has an Ansible role that does the
whole deploy.

## Documentation

- [Getting started](docs/getting-started.md): the lab on your laptop, then
  a first network of two machines.
- [Workloads](docs/workloads.md): each kind of workload, how it joins with
  each runtime, and its address and name.
- [Adopting](docs/adopting.md): moving existing machines and services onto
  the overlay, host firewalls included.
- [Operations](docs/operations.md): deploying, health checks,
  troubleshooting, upgrades and removal.
- [Reference](docs/reference.md): every declaration key, facts field,
  command, flag, name and path.
- [Architecture](docs/architecture.md): how it is built, and the reasons
  behind the main decisions.
- [Related projects](docs/related.md): how wlnet compares with other
  overlays and meshes.
- [Threat model](docs/threat-model.md): what is protected, against whom,
  and where that stops.

## Development

```
make check      # gofmt, go vet, golangci-lint, shellcheck
make test       # unit tests with the race detector and coverage
make e2e        # go test -tags e2e ./e2e/...: end-to-end and adversarial
make bench      # TestBench: what identity and policy cost
```

Reports go to `reports/`.

The lab is a throwaway three-machine network of namespaces, run
without root: `e2e/lab`, driven by hand with `go run ./e2e/cmd/lab`.
The tests in `e2e/` apply `testdata/lab` on it for each transport.
`TestE2E` checks reachability, names, forged sources, flows, tampering
and repairs; `TestAdversarial` tries each way a local principal could
send from an address it does not own. Most cases are decided by
tracing their packets through nftables. `TestBench` (`make bench`)
measures what the identity layer and policy cost. As root with
`E2E_DOCKER=1`, `TestE2E`'s wireguard lab takes db's namespace from a
real Docker container. A run cut short by a timeout leaves its labs up
until the next run or `go run ./e2e/cmd/lab reclaim`. `vmtest/vm.sh up`
starts Debian, Ubuntu and Fedora VMs under QEMU, and `vmtest/run.sh`
deploys wlnet on them with [contrib/ansible](contrib/ansible) (it needs
ansible-core) and checks it with each distribution's firewall, network
manager and runtimes.

## License

wlnet is licensed under the GNU General Public License, version 3 or
later (SPDX: GPL-3.0-or-later). See [LICENSE](LICENSE).
