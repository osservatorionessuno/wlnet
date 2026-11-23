# wlnet

wlnet gives each workload on a few Linux machines its own IPv6 address.
It is meant for Docker, rootless Podman and plain processes, with no
daemon, control server, database or protocol between machines. The
network is compiled from files kept in git, and each machine applies its
own part.

The overlay is IPv6 only, with a private prefix and, if asked, a public
address per workload for reaching the internet. It runs over WireGuard
or over plain routing on a network you trust. A pure compiler turns
declarations and facts into a plan per machine, rendered to
systemd-networkd files and a batch of routes for `ip`.

Experimental: formats and commands may change.

## Development

```
go test ./...
lab/e2e.sh      # every transport; KEEP=1 leaves the lab up
```

The lab (`lab/lab.sh`) is a throwaway three-machine network of
namespaces, run without root. `lab/e2e.sh` applies `testdata/lab` there
for each transport, as networkd would, and checks that every overlay
address answers from every machine, the routes, the WireGuard handshakes
and the MTU.

The lab needs iproute2, util-linux, wireguard-tools, nftables, tcpdump
and unprivileged user namespaces.

To compile the lab's declarations without a lab:

```
go build -o bin/wlnet ./cmd/wlnet
bin/wlnet compile -d testdata/lab/decl.yml -f testdata/lab/facts.yml -n n1 -plan
```

On a machine, the compiled files go to the paths under `/etc` they are
written to: systemd-networkd files for `wln0` and `wlnwg` in
`/etc/systemd/network/`, and `wlnet-routes.service`, which loads
`/etc/wlnet/routes.batch` once networkd is up. Every route it adds
carries route protocol 47, so stopping the unit flushes exactly them.

## License

wlnet is licensed under the GNU General Public License, version 3 or
later (SPDX: GPL-3.0-or-later). See [LICENSE](LICENSE).
