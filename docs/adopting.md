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
- **firewalld** drops traffic forwarded to `netns` workloads and rejects
  traffic to `process` workloads;
- **Docker with IPv6 filtering on** (`"ip6tables": true`) drops traffic
  forwarded to `netns` workloads, its own holders included.

A plain `nftables.service` ruleset and Docker without IPv6 filtering
drop nothing. wlnet never touches another tool's rules, so add these
allowances in that tool's configuration. Apart from WireGuard's port,
the ufw and firewalld rules accept traffic whose source and destination
are both in the overlay prefix, on any interface. In the Docker rules,
the transport is `wlnwg` in WireGuard mode (your link with
`transport.link`) and the underlay interface in routed mode.

```
# ufw
ufw allow 51820/udp                 # WireGuard mode without transport.link
ufw allow from <overlay prefix> to <overlay prefix>
ufw route allow from <overlay prefix> to <overlay prefix>

# firewalld: a policy to the machine (HOST) and one forwarded (ANY)
r='rule family=ipv6 source address=<overlay prefix> destination address=<overlay prefix> accept'
for p in wlnet-in:HOST wlnet-fwd:ANY; do
  firewall-cmd --permanent --new-policy "${p%:*}"
  firewall-cmd --permanent --policy "${p%:*}" --add-ingress-zone ANY
  firewall-cmd --permanent --policy "${p%:*}" --add-egress-zone "${p#*:}"
  firewall-cmd --permanent --policy "${p%:*}" --add-rich-rule="$r"
done
firewall-cmd --permanent --policy wlnet-in --add-port=51820/udp   # as for ufw
firewall-cmd --reload

# Docker's IPv6 filtering (persist with whatever restores ip6tables rules)
ip6tables -I DOCKER-USER -i <transport> -d <overlay prefix> -j ACCEPT
ip6tables -I DOCKER-USER -i wlnv+ -j ACCEPT
ip6tables -I DOCKER-USER -o wlnv+ -j ACCEPT
```

51820 is the default WireGuard port; a node with `wireguard_port` in
its facts needs that one instead. With clients, it must be open to
wherever they connect from, in front of the machine too (a cloud
security group, a NAT forwarding the `endpoint` to it). Running the
firewalld commands again reports `NAME_CONFLICT` for the existing
policies and changes nothing.
Workloads need no further rules for Docker, Podman or pasta.

In policy `enforce`, allowing the overlay prefix is safe, because the
overlay's own filter checks identity and policy on it. In `log` or
`off`, host services listening on `[::]` also receive what workloads and
peers send to the `process` workloads' addresses (see the
[threat model](threat-model.md#the-machines-own-services)). `wlnet check`
keeps noting other firewall chains that can drop overlay traffic, since
it cannot tell whether their rules let it through, so test with a
declared flow.

## An existing WireGuard mesh

If the machines already share a WireGuard network managed by another
tool, route over it instead of adding a second one:

```yaml
transport: { mode: wireguard, link: wg0 }
```

wlnet never configures that link. In the tool that does, add each
machine's overlay `/64` to its peer `AllowedIPs`; `apply up` refuses,
naming what is missing, until it is there. Add each client's address to
its device's peer too: until it is there, `apply up` and `wlnet check`
name the client, and nothing from that address is accepted. Every
machine must be a direct peer of every other. The link's MTU is the
`link_mtu` fact (1420 by default), and its name must not start with
`wln`. `apply down` leaves the link and its peers alone.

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

With `overlay.hosts: true` the names appear in the holder's hosts file,
which the service shares. Without it, give the holder `extra_hosts:`
from `wlnet hosts -json`.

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
