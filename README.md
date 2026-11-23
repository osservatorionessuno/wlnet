# wlnet

wlnet gives each workload on a few Linux machines its own IPv6 address,
which nothing else can send from. It is meant for Docker, rootless
Podman and plain processes, with no daemon, control server, database or
protocol between machines. The network is compiled from files kept in
git, and each machine applies its own part.

The overlay is IPv6 only, with a private prefix and, if asked, a public
address per workload for reaching the internet. It runs over WireGuard
or over plain routing on a network you trust. A pure compiler turns
declarations and facts into a plan per machine, rendered to files and a
shell script that loads them with `ip`, `nft` and `wg`.

Experimental: formats and commands may change.

## Development

```
go test ./...
lab/e2e.sh      # every transport; KEEP=1 leaves the lab up
```

The lab (`lab/lab.sh`) is a throwaway three-machine network of
namespaces, run without root. `lab/e2e.sh` applies `testdata/lab` there
for each transport and checks reachability and forged sources.

The lab needs iproute2, util-linux, wireguard-tools, nftables, tcpdump,
unprivileged user namespaces and, for `e2e.sh`, a subordinate uid and
gid range for your user.

To compile the lab's declarations without a lab:

```
go build -o bin/wlnet ./cmd/wlnet
bin/wlnet compile -d testdata/lab/decl.yml -f testdata/lab/facts.yml -n n1 -plan
```

On a machine, the compiled units go in `/etc/systemd/system/` and the
other compiled files, scripts included, in `/etc/wlnet`:

```
/etc/wlnet/apply up     # filter, links, addresses, routes
/etc/wlnet/apply down   # remove what the overlay owns
```

## License

wlnet is licensed under the GNU General Public License, version 3 or
later (SPDX: GPL-3.0-or-later). See [LICENSE](LICENSE).
