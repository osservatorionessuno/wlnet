# wlnet

wlnet gives each workload on a few Linux machines its own IPv6 address,
which nothing else can send from, and lets through only the connections
you declare. It works for Docker, other runtimes that join a network
namespace by path, and plain processes, with no daemon, control server,
database or protocol between machines. The network is compiled from
files kept in git, and each machine applies its own part.

The overlay is IPv6 only, with a private prefix and, if asked, a public
address per workload for reaching the internet. It runs over WireGuard
or over plain routing on a network you trust, and checks each flow on
both ends. A pure compiler turns declarations and facts into a plan per
machine, rendered to files and a shell script that loads them with `ip`,
`nft` and `wg`.
[Architecture](docs/architecture.md) explains how it is built and why.

## Status

wlnet is experimental, and its formats and commands may change.

Everything described here is covered by the unit tests, which run in CI,
and by the local suites under [Development](#development): both
transports, the identity filter, policy, every workload kind and the
watcher, except rootless containers through pasta.

Known limits:

- Workloads on the host's network (`kind: process`) have weaker
  guarantees than those with a namespace of their own.
- Renaming a workload changes its address.
- Public egress addresses need the provider to route the node's `/64` to
  it. wlnet sets up no proxy NDP for a `/64` that is only on-link.

Planned next: a choice of init integration (systemd, OpenRC or none) at
compile time.

## Development

```
go test ./...
lab/e2e.sh      # every transport; KEEP=1 leaves the lab up
lab/bench.sh    # what identity and policy cost
```

The lab (`lab/lab.sh`) is a throwaway three-machine network of
namespaces, run without root. `lab/e2e.sh` applies `testdata/lab` there
for each transport and checks reachability, forged sources, flows and
repairs. Run as root with Docker (`sudo lab/e2e.sh`), it also adopts real
containers.

The lab needs iproute2, util-linux, wireguard-tools, nftables, tcpdump,
unprivileged user namespaces and, for `e2e.sh`, a subordinate uid and
gid range for your user. `bench.sh` also needs iperf3 and netperf.

To compile the lab's declarations without a lab:

```
go build -o bin/wlnet ./cmd/wlnet
bin/wlnet compile -d testdata/lab/decl.yml -f testdata/lab/facts.yml -n n1 -plan
bin/wlnet hosts -d testdata/lab/decl.yml -json
```

On a machine, the compiled units go in `/etc/systemd/system/` and the
other compiled files, scripts included, in `/etc/wlnet`:

```
/etc/wlnet/apply up     # filter, links, namespaces, addresses, routes
/etc/wlnet/apply down   # remove what the overlay owns
/etc/wlnet/watch        # with Docker holders: re-apply when one starts
```

## License

wlnet is licensed under the GNU General Public License, version 3 or
later (SPDX: GPL-3.0-or-later). See [LICENSE](LICENSE).
