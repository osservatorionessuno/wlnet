# wlnet

wlnet gives each workload on a few Linux machines its own IPv6 address,
which nothing else can send from, and lets through only the connections
you declare. It works for Docker, other runtimes that join a network
namespace by path, and plain processes, with no control server, database
or protocol between machines. The network is compiled from files kept in
git, and each machine applies its own part. A small watcher on each
machine keeps its table as compiled; stopping it breaks nothing except
drift repair.

The overlay is IPv6 only, with a private prefix; workloads reach the
internet as they already do. It runs over WireGuard or over plain
routing on a network you trust, and checks each flow on both ends. A
pure compiler turns declarations and facts into a plan per machine,
rendered to files that `wlnet apply` loads with `ip`, `nft` and `wg`.
[Architecture](docs/architecture.md) explains how it is built and why.

## Status

wlnet is experimental, and its formats and commands may change.

Everything described here is covered by the unit tests, which run in CI,
and by the local suites under [Development](#development): both
transports, the identity filter, policy, every workload kind and the
watcher, except rootless containers through pasta.

Known limits:

- A process with `CAP_NET_RAW` on a machine can forge packets as that
  machine's workloads.
- Workloads on the host's network (`kind: process`) have weaker
  guarantees than those with a namespace of their own.
- Renaming a workload changes its address.

Planned next: an egress filter that closes the `CAP_NET_RAW` gap,
rootless containers in namespaces of their own, and a choice of init
integration (systemd, OpenRC or none) at compile time.

## Development

```
make check      # gofmt, go vet, golangci-lint, shellcheck
make test       # unit tests with the race detector and coverage
make e2e        # lab/e2e.sh and lab/adversarial.sh
make bench      # lab/bench.sh: what identity and policy cost
```

Reports go to `reports/`.

The lab (`lab/lab.sh`) is a throwaway three-machine network of
namespaces, run without root. `lab/e2e.sh` applies `testdata/lab` there
for each transport and checks reachability, forged sources, flows and
repairs. Run as root with Docker (`sudo make e2e`), it also adopts real
containers. `lab/adversarial.sh` tries each way a local principal could
send from an address it does not own.

The lab needs iproute2, util-linux, wireguard-tools, nftables, tcpdump,
unprivileged user namespaces and, for `e2e.sh`, a subordinate uid and
gid range for your user. `bench.sh` also needs iperf3 and netperf.

To compile the lab's declarations without a lab:

```
go build -o bin/wlnet ./cmd/wlnet
bin/wlnet compile -d testdata/lab/decl.yml -f testdata/lab/facts.yml -n n1 -plan
bin/wlnet hosts -d testdata/lab/decl.yml -json
```

On a machine, the binary goes in `/usr/local/bin/wlnet`, where the
compiled systemd units expect it, the units in `/etc/systemd/system/`,
and the other compiled files in `/etc/wlnet`:

```
wlnet facts -d decl.yml -n n1 -genkey   # this machine's facts
wlnet apply up                          # filter, links, namespaces, addresses, routes
wlnet apply down                        # remove what the overlay owns
wlnet watch                             # re-apply when the table is lost or edited
wlnet check                             # what apply cannot see
```

## License

wlnet is licensed under the GNU General Public License, version 3 or
later (SPDX: GPL-3.0-or-later). See [LICENSE](LICENSE).
