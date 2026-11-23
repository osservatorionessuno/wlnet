// Package reconcile will be the agent-mode applier: read live kernel state
// (netlink, nftables, docker), diff it against a plan, and converge, touching
// only objects carrying the ownership markers in package plan (wln* links,
// route protocol 47, table inet wlnet, labelled holder containers).
//
// Roadmap step 9 (docs/design.md). Intentionally empty until then; the
// compiler and renderer must stay free of netlink and docker imports so they
// remain pure and testable without hosts.
package reconcile
