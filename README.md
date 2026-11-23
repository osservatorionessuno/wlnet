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
lab/lab.sh up       # n1 and n2 on one segment, n3 on another
lab/lab.sh check    # ping matrix over the underlay
lab/lab.sh shell n1
lab/lab.sh down
```

The lab (`lab/lab.sh`) is a throwaway three-machine network of
namespaces, run without root. `lab/lab.sh doctor` checks the tools and
the kernel's link types.

The lab needs iproute2, util-linux, wireguard-tools, nftables, tcpdump
and unprivileged user namespaces.

To compile the lab's declarations:

```
go build -o bin/wlnet ./cmd/wlnet
bin/wlnet compile -d testdata/lab/decl.yml -f testdata/lab/facts.yml -n n1 -plan
```

On a machine, the compiled files go to the paths under `/etc` they are
written to: systemd-networkd files for `wln0` and `wlnwg` in
`/etc/systemd/network/`, and `wlnet-routes.service`, which loads
`/etc/wlnet/routes.batch` once networkd is up. Every route it adds
carries protocol 77, so stopping the unit flushes exactly them.

## License

wlnet is licensed under the GNU General Public License, version 3 or
later (SPDX: GPL-3.0-or-later). See [LICENSE](LICENSE).
