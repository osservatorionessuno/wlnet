# Related projects

wlnet is for a fixed set of Linux machines without an orchestrator. The
network is compiled from declarations in git into files for each machine,
and each machine applies its own. There is no server, no shared database
and no agents talking to each other. Every workload gets its own IPv6
address, checked on every packet on its machine, and flows between
workloads are declared and enforced on both ends. How it is built is in
[architecture](architecture.md).

## Nebula

[Nebula](https://github.com/slackhq/nebula) is the closest in spirit. Each
host holds a certificate from your own CA carrying its address and
groups, and enforces a group-based firewall. Identity there is per host
certificate. wlnet tells workloads on one machine apart by address, uses
kernel WireGuard or plain routing, and compiles everything ahead of time.

## Uncloud

[Uncloud](https://uncloud.run) builds a WireGuard mesh with a subnet per
machine held by Docker's bridge, and shares cluster state at runtime
through a CRDT database. wlnet's address plan follows the same model, with
an IPv6 `/64` per machine, but its state is compiled from git, rootless
Podman and processes are workloads too, and flows are enforced.

## innernet

[innernet](https://github.com/tonarino/innernet) manages a WireGuard
network from a coordination server, with access control by CIDR. Using
address ranges as access-control primitives is an idea wlnet builds on,
without the server.

## Tailscale, NetBird, Netmaker

[Tailscale](https://tailscale.com/kb), [NetBird](https://netbird.io) and
[Netmaker](https://www.netmaker.io) build WireGuard meshes managed by a
coordination service, with NAT traversal and relays. Containers join as
peers with an agent or sidecar, or behind a routing peer. wlnet has no
coordination service and no per-workload agent, and does not traverse
NAT.

## Kubernetes network plugins

Kubernetes network plugins such as [Flannel](https://github.com/flannel-io/flannel),
[Calico](https://docs.tigera.io/calico/latest/about/) and
[Cilium](https://docs.cilium.io) do this job inside a cluster, with
Kubernetes or etcd as their datastore. wlnet's point-to-point veths with a
link-local next hop follow Calico's scheme, which IPv6 makes simpler.

## Flannel outside Kubernetes, Docker overlay networks

Flannel outside Kubernetes needs etcd, and
[Docker's overlay networks](https://docs.docker.com/engine/network/drivers/overlay/)
need a swarm. wlnet needs neither, and puts every workload on one network
with each flow declared.

## Nomad

[Nomad](https://developer.hashicorp.com/nomad/docs/networking) in bridge
mode keeps a group's namespace in a placeholder container, the pattern
wlnet's Docker holder uses.
