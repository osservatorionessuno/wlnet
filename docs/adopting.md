# Adopting existing machines

Moving machines and services that already run onto the overlay without
a flag day. wlnet attaches next to what is there, so old paths keep
working while clients move, and you remove them last. Day-to-day running
is in [operations](operations.md).

## Deploy order

Addresses follow from the declarations alone, so configuration that
needs a literal overlay address can be generated first, with
`wlnet hosts -d decl.yml` (or `-json` for templates). The rest needs
facts from the machines, so a deploy runs in this order:

1. Install the binary and both units.
2. Create the workloads' users.
3. On each machine, run `wlnet facts -d decl.yml -n <node> -genkey`
   and collect its output.
4. Compile per machine and place each result in `/etc/wlnet`.
5. Start or reload `wlnet`, and enable `wlnet-watch`.
6. Start or restart the workloads.

Services that bind an overlay address need `After=wlnet.service` and
`Wants=wlnet.service`, or they can fail with "cannot assign requested
address".

## Firewalls already on the machines

This is the most common reason a first deployment fails. In nftables an
`accept` in one table does not stop another table from dropping. Pings
and WireGuard get through, but by default:

- **ufw** drops traffic forwarded to `netns` workloads and rejects
  traffic to `process` workloads;
- **firewalld** drops traffic forwarded to `netns` workloads;
- **Docker with IPv6 filtering on** (`"ip6tables": true`) drops traffic
  forwarded to `netns` workloads, its own holders included.

A plain `nftables.service` ruleset and Docker without IPv6 filtering
drop nothing. wlnet never touches another tool's rules, so add these
allowances in that tool's configuration. The transport interface is
`wlnwg` in WireGuard mode (your link with `transport.link`) and the
underlay interface in routed mode.

```
# ufw
ufw allow 51820/udp
ufw allow in on wlnwg        # routed: ufw allow in on <underlay> to <overlay prefix>
ufw route allow in on wlnwg
ufw route allow out on wlnwg
ufw route allow in on wlnv+
ufw route allow out on wlnv+

# firewalld
firewall-cmd --permanent --zone=trusted --add-source=<overlay prefix>
firewall-cmd --permanent --add-port=51820/udp      # WireGuard mode
firewall-cmd --reload

# Docker's IPv6 filtering (persist with whatever restores ip6tables rules)
ip6tables -I DOCKER-USER -i wlnwg -j ACCEPT
ip6tables -I DOCKER-USER -o wlnwg -j ACCEPT
ip6tables -I DOCKER-USER -i wlnv+ -j ACCEPT
ip6tables -I DOCKER-USER -o wlnv+ -j ACCEPT
# routed: -i/-o <underlay> with -d/-s <overlay prefix> instead of wlnwg
```

Docker, Podman and pasta need none of these rules. Allowing the paths
wholesale is safe, because the overlay's own filter checks identity and
policy on them. `wlnet check` keeps noting other firewall chains that
can drop overlay traffic, since it cannot tell whether their rules let
it through, so test with a declared flow.

## An existing WireGuard mesh

If the machines already share a WireGuard network managed by another
tool, route over it instead of adding a second one:

```yaml
transport: { mode: wireguard, link: wg0 }
```

wlnet never configures that link. In the tool that does, add each
machine's overlay `/64` to its peer `AllowedIPs`; `apply up` refuses,
naming what is missing, until it is there. Every machine must be a
direct peer of every other. The link's MTU is the `link_mtu` fact (1420
by default), and its name must not start with `wln`. `apply down`
leaves the link and its peers alone.

## Compose services

Each service gets a holder container that keeps its namespace,
declared with
`netns_from: "docker:<holder>"` (see [workloads](workloads.md)). The
service's Compose networks and published ports move to the holder.
Then:

1. **Attach.** Deploy the holder and the declaration, with the
   machine's policy in `log` (`nodes.<name>.policy: log`). The service
   keeps its old network and gains its overlay address, and undeclared
   flows are logged instead of dropped.
2. **Move clients** to the overlay name one at a time, declaring each
   flow.
3. **Enforce** once the log shows no undeclared flows.
4. **Detach.** Drop the holder's published ports and Compose network,
   and finally run it with `network_mode: none`.

Containers get their own `/etc/hosts`, so give the holder the overlay
names in `extra_hosts:`, generated from `wlnet hosts -json`, or configure
the service with addresses.

## Rootless Podman services

A service run by a rootless user becomes a `netns` workload owned by
that user, one workload per user per machine. The uid goes in the
facts, and on systemd machines the user must linger. The container
moves to the overlay's namespace when it restarts and stops publishing
ports on the host then, so move their clients to the overlay first or
keep them through pasta's port forwarding.

## systemd services

A service joins the overlay's namespace with `NetworkNamespacePath=`
and loses the host's network. Give it pasta or your own NAT if it needs
the internet.

## Services that must stay on the host's network

A reverse proxy on the public address becomes a `process` workload:

- run it under a user of its own, declared as the workload's `user`;
- have that user create the listening sockets. With a root master
  process or systemd socket activation, replies to other machines leave
  as root and are dropped. For ports below 1024 use
  `AmbientCapabilities=CAP_NET_BIND_SERVICE`.

Its guarantees are weaker than a `netns` workload's; see the
[threat model](threat-model.md).

## Undoing it

`systemctl stop wlnet` runs `apply down`, which removes everything wlnet
added except namespaces a process is still in. Services that kept their
previous network keep working. To remove wlnet for good, see
[operations](operations.md#removing-it).
