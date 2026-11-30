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
workload's address may leave only through its own interface. A
`process` workload's address may leave the machine only from sockets
owned by its user. No other process may send from any other overlay
address except the machine's own. That last rule matters because
binding a foreign address needs no privilege (`IPV6_FREEBIND`), and it
works because a `netns` workload's traffic is forwarded and never passes
the output hook.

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

## Who it defends against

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
  source or a raw IP socket (`spoof_drops`, or the kernel refuses);
- **reaches no workload** with policy enforced, since no flow is from a
  user that is not a workload;
- **as a rootless Podman user**, holds the identity of the one workload
  it owns on that machine and nothing more.

## Known limits

`lab/adversarial.sh` tries every way a local principal might send from
an address it does not own, in each transport, with policy flushed so
only identity decides. Each case must be refused, dropped with its
counter growing, or delivered as one of these limits.

**`CAP_NET_RAW` on the host.** A packet socket hands a frame straight to
a device, past every IP hook. An owner check at netdev egress drops
those leaving through the transport or a workload's veth with an overlay
source the sender does not own (`egress_drops`). A user with
`CAP_NET_RAW` in the host's network namespace can still send as any
workload of its own machine to its `process` workloads, through `lo`. It
can also capture the replies, so this is impersonation, not a blind
forgery. In routed mode it can also send blind packets as other
machines' workloads. Docker grants `CAP_NET_RAW` by default: drop it
from host-network containers (`--cap-drop NET_RAW`) and treat it like
root. Inside a namespace it changes nothing.

**Inside a machine, the identity is the user.** The address rules apply
to packets leaving the machine. Same-machine traffic goes over `lo`,
where policy matches the sending user rather than the source address.
In `enforce` that is closed, since users that are not workloads have no
flows. In `log` or `off`, a local process can send to a same-machine
workload from any overlay source. The machine's own overlay address
identifies the machine, and any local process may send from it.

**Sources, not listeners.** The rules control who sends from an
address, not who listens on it. Any user may bind a stopped `process`
workload's address and port. Clients on other machines are not fooled,
because the impostor's replies leave as the wrong user and are dropped.
Same-machine clients are. `netns` workloads have no such gap, and
`wlnet check` warns about listeners owned by the wrong user.

**Root-created listening sockets.** nftables sees the user that created
a socket. A `process` workload whose listening socket root created,
through systemd socket activation or a root master process, cannot
serve other machines: its TCP SYN-ACKs and UDP replies leave as root and
are dropped. Create the socket as the workload's user; `wlnet check`
flags it otherwise.

TCP replies sent without a socket, such as SYN cookies and TCP Fast
Open, are outside what the tests cover.

## What it does not defend against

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

The overlay addresses held on the host, the machine's own and its
`process` workloads', are ordinary local addresses. A service listening
on `[::]`, such as sshd, listens on them too. With policy in `enforce`
no flow names those ports, so they stay closed. In `log` or `off`, any
workload or peer may reach them, so use those modes only where that is
acceptable, or bind host services to specific addresses. `netns`
workloads never reach the host through their interface.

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
| a compromised machine | its own workloads only | its own, and blind packets as other machines' |
| a compromised `netns` workload | itself and its flows only | the same |
| local users | nothing; with `CAP_NET_RAW` on the host, its machine's workloads | the same, and blind packets as other machines' workloads |
| a stopped `process` workload's address | another user may answer same-machine clients | the same |
| root on a machine | that machine's workloads | the same, and blind packets as other machines' |

*Blind* means one-way packets with no replies: no TCP connection, and a
risk only to UDP that trusts source addresses.
