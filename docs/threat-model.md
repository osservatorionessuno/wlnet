# Threat model

What the overlay protects, against whom, and where it stops. How the
pieces fit together is in the [architecture](architecture.md).

## What is protected

1. **Identity.** A packet from a workload's address was sent by that
   workload. Its machine drops anything else sent from that address,
   and the receiving machine checks where it came from.
2. **Reachability.** A workload is reached only by the flows declared to
   it. The sender's machine drops everything else, and so does the
   receiver's.
3. **Transit**, in WireGuard mode. Traffic between machines is encrypted
   and authenticated.

Policy is only as strong as identity: a flow from `web` means "whoever
owns web's address".

## How identity is enforced

Each machine ties every overlay address it holds to one owner. A `netns`
workload's address may leave only through its own interface. A `process`
workload's address may be sent from only by sockets owned by its user,
toward other machines or its own. The machine's own address carries
ICMPv6 only, in both directions, and any local user may send ICMPv6 from
it: wlnet's pings to its peers and the kernel's errors use it. No other
process may send from any overlay address. That last rule matters
because binding a foreign address needs no privilege (`IPV6_FREEBIND`),
and it works because a `netns` workload's traffic is forwarded and
carries no socket.

A client's address is bound to its key on every machine: WireGuard
accepts a packet from it only if the key that decrypted it is the
client's.

On the receiving side, Linux accepts a packet for any local address on
any interface, so an entry rule accepts overlay destinations only from
the transport, the machine's own workloads, or the machine itself
(`entry_drops`). A reverse-path check drops overlay sources arriving
where their replies would not leave (`rpf_drops`). Inside each
namespace, a small table drops packets for the workload's address that
arrive on any other interface than its overlay one (`foreign_drops`).

## Forging a source is not impersonating

A packet with another workload's address as its source is a forgery. It
becomes impersonation only if the forger also gets the replies, and
those go to the real workload. A forger anywhere else is **blind**. It
cannot complete a TCP handshake or read anything back. Its one-way
packets are harmless to TCP services and a risk to UDP protocols that
trust the source address without authenticating it.

## Scenarios

### Hosts on the internet

Overlay addresses are private (ULA) and accepted only through the
overlay. A packet for one arriving any other way is dropped
(`entry_drops`).

### Other hosts on the underlay network

- **WireGuard:** they get nothing. Only peers holding a machine's key
  get through, each only from its own machine's addresses.
- **Routed:** the overlay relies on the underlay letting only the
  machines send from overlay addresses, as on a cloud network with
  anti-spoofing. On a plain LAN, any host can send blind packets as
  other machines' workloads, and one that gets on the path (by
  neighbour-discovery spoofing, say) reads and alters the unencrypted
  traffic. The compiler refuses global underlay addresses unless the
  underlay is declared private.

### Another machine of the overlay, compromised

- **WireGuard:** it can send as its own workloads and nobody else, since
  each peer is pinned to its machine's addresses. Receivers check every
  flow themselves, so its workloads still reach only what flows allow.
- **Routed:** it can also send blind packets as other machines'
  workloads, unless the underlay checks each machine's sources.
- It is not a router for others. A machine accepts from the transport
  only traffic for its own `/64`.

### A client, compromised or its key stolen

Whoever holds a client's key is that client until it is removed from
the declarations and every machine is deployed. It:

- **cannot send as another client, a workload or a machine.** Every
  machine's WireGuard drops what it sends from any other address;
- **reaches only what flows from it allow**, checked by the receiving
  machine;
- **cannot use a machine to reach another client**, nor another
  machine's workloads through it (`entry_drops`).

On a machine in policy `log` or `off`, a client reaches every workload
there, as any source does.

What a machine's network stack sends a client is only replies and
ICMPv6, whatever the policy mode (`client_drops`). A packet socket
skips that rule ([known limits](#known-limits)). A compromised machine
cannot send as a client, since its peers are pinned to its own `/64`,
but its root can remove the rule and reach whatever the device listens
on over the overlay. Firewall the device's services as on any network.

### A compromised workload

Even with its own root and `CAP_NET_ADMIN` in its namespace, as a
rootless container's root has, a `netns` workload:

- **cannot send as another workload.** A forged address, a raw or
  packet socket, or a device of its own are dropped where its traffic
  enters the host (`spoof_drops`);
- **reaches only what flows allow it**, as itself;
- **cannot reach the host or the underlay through its overlay
  interface** (`outside_drops`).

A neighbour on another network of its namespace, such as a container on
a Docker bridge kept during a migration, cannot deliver a forged packet
to its overlay address (`foreign_drops`). A `process` workload shares
the host's network and is covered as a local user.

### Local users on a machine

A user without `CAP_NET_ADMIN` or `CAP_NET_RAW` in the host's network
namespace, uid 0 with those dropped included:

- **cannot send as a workload** by binding its address,
  `IPV6_FREEBIND`, `ip_nonlocal_bind`, `IPV6_TRANSPARENT`, a per-packet
  source or a raw IP socket (`egress_drops` leaving the machine,
  `spoof_drops` on the same machine, or the kernel refuses);
- **reaches nothing over the overlay** but ICMPv6, whatever the policy
  mode, unless it is a workload's user: it holds no overlay address, so
  what it sends there is dropped (`egress_drops`, or `spoof_drops` on
  the same machine);
- **as a rootless Podman user**, holds the identity of the one workload
  it owns on that machine and nothing more.

## Known limits

`TestAdversarial` (`e2e/adversarial_test.go`) tries every way a local
principal might send from an address it does not own, in each
transport, with policy flushed so only identity decides. Each case must
be refused or first dropped by the rule expected, but for one sent with
the namespace filter removed, which shows the hole it closes; sends from
owned sources must be delivered.

**`CAP_NET_RAW` on the host.** A packet socket hands a frame straight to
a device, past every IP hook. An owner check at netdev egress drops
those leaving through the transport or a workload's veth with an overlay
source the sender does not own (`egress_drops`), and a frame handed to
`lo` comes back in without the connection-tracking entry a socket's
packet carries, so it is dropped (`spoof_drops`). A user with
`CAP_NET_RAW` can still:

- send to the machine's namespaced workloads as any of its workloads,
  with an AF_XDP socket on their veths, which skips the egress hook;
- open connections to clients from an overlay address it owns, with a
  packet socket on the WireGuard link, which skips the rule that lets
  only replies reach them;
- in routed mode, send blind packets as other machines' workloads, with
  an AF_XDP socket on the underlay, or a packet socket on a device below
  or beside it (a bond member, a VLAN's parent, a bridge port, another
  NIC on the segment), which wlnet does not check. On an underlay that
  is not Ethernet, a frame labelled other than IPv6 passes the check.

Only the second reaches a WireGuard link, and only from the sender's
own addresses. Treat `CAP_NET_RAW` on the host like root. Docker grants
it by default, and its default seccomp profile allows AF_XDP sockets:
drop it from host-network containers
(`--cap-drop NET_RAW`). For a service, `RestrictAddressFamilies=~AF_XDP`
in its unit refuses AF_XDP sockets. Inside a workload's namespace,
`CAP_NET_RAW` gives none of this.

**Inside a machine.** Same-machine traffic goes over `lo`, where the
kernel gives a packet the destination's own address as its source. wlnet
rewrites it to its sender's: a workload's user gets its workload's
address, and another user's packet is dropped (`spoof_drops`). Policy
then matches addresses on every path. A UDP server listening on `[::]`
answers same-machine clients only if it uses `IPV6_PKTINFO`: otherwise
its reply leaves from the client's address, which the rewrite cannot
match (`wlnet check` notes such listeners).

**A WireGuard link managed elsewhere.** With `transport.link`, the
link's owner binds each machine's `/64` and each client's address to
its key. `apply` enforces that binding each time it runs, and `wlnet
check` reports a client accepted whose peer no longer carries its
address. In between, if the owner takes an address off its peer while
another peer covers it, such as a hub with `::/0`, that peer can send as
its owner until the next `apply`.

**Sources, not listeners.** The rules control who sends from an address,
not who listens on it. Any user may bind a stopped `process` workload's
address and port, but no client is fooled, on another machine or the
same one: the impostor's replies leave as the wrong user and are
dropped. `wlnet check` warns about listeners owned by the wrong user.

**Root-created listening sockets.** nftables sees the user that created
a socket. A `process` workload whose listening socket root created,
through systemd socket activation or a root master process, cannot serve
clients over the overlay: its replies after the TCP handshake, and its
UDP replies, leave as root and are dropped. Create the socket as the
workload's user; `wlnet check` flags it otherwise.

TCP replies sent without a socket, such as SYN cookies and TCP Fast
Open, are outside what the tests cover.

## Out of scope

- **Root on a machine**, meaning `CAP_NET_ADMIN` in the host's network
  namespace. It can rewrite the firewall, routes and files, read the
  machine's traffic and send as its workloads. Over WireGuard it cannot
  claim other machines' workloads.
- **Denial of service**, including exhausting connection tracking.
- **Traffic analysis** on the underlay.
- **The internet side.** Workloads' internet traffic, and ports a
  runtime publishes around the overlay, do not go through it.
- **Applications themselves.** The overlay does not authenticate users
  or replace an application's access control.

## The machine's own services

The machine's own overlay address takes ICMPv6 only, so no host service
is reached through it (`entry_drops`). The `process` workloads'
addresses are ordinary local addresses, and a service listening on
`[::]`, such as sshd, listens on them too. Its replies leave as its own
user, not the workload's, and are dropped, but in `log` or `off` what
workloads and peers send it still arrives: bind host services to
specific addresses. `netns` workloads never reach the host through their
interface.

The other way, a host process that is no workload's reaches workloads
over the overlay with ICMPv6 only, so monitoring or health checks run on
a machine against its workloads must run as a workload's user.

## Policy modes

- **`enforce`** (the default) gives everything above.
- **`log`** lets undeclared flows through, counted and logged, for
  rolling policy out. Identity holds; reachability does not.
- **`off`** keeps identity only.

Identity has no log mode. A machine can override the mode with
`nodes.<name>.policy`.

## Summary

| | WireGuard | routed |
|---|---|---|
| internet hosts | kept out | kept out |
| other underlay hosts | kept out | kept out if the underlay prevents spoofing; otherwise blind packets as other machines' workloads, and an on-path host reads and alters traffic |
| a compromised machine | its own workloads only; its root can also open connections to clients | its own, and blind packets as other machines' |
| a compromised `netns` workload | itself and its flows only | the same |
| a client, or its stolen key | itself and its flows only | no clients |
| local users | nothing; with `CAP_NET_RAW` on the host, its machine's workloads, and connections to clients | nothing; with `CAP_NET_RAW` on the host, its machine's workloads, and blind packets as other machines' workloads |
| root on a machine | that machine's workloads | the same, and blind packets as other machines' |

*Blind* means one-way packets with no replies: no TCP connection, and a
risk only to UDP that trusts source addresses.
