# Deploying wlnet with Ansible

A role and two playbooks that do the deploy in
[adopting](../../docs/adopting.md#deploy-order) and
[operations](../../docs/operations.md#deploying-a-change): install the
binary and units, collect the facts, compile on the controller and
apply. `vmtest/run.sh` deploys its machines with them.

Create the workloads' users first, then:

```
ansible-playbook -i inventory.yml collect-facts.yml   # writes facts.yml
ansible-playbook -i inventory.yml deploy.yml
```

Run `collect-facts.yml` again when a machine is added, its underlay
changes, or a workload's user is added or changes uid, and `deploy.yml`
on every change to the declarations or the binary. A `deploy.yml` run
with nothing to change changes nothing, and `deploy.yml --check --diff`
shows what one would change. Read the `wlnet check` findings each run
shows: the first start reports a partial failure only in the journal,
and leaves it to the watcher to retry.

## Inventory

The machines are in the group `wlnet` ([example](inventory.example.yml)).
A machine's node name in `decl.yml` is its inventory name, or
`wlnet_node` when they differ.

## Variables

| variable | default | |
|---|---|---|
| `wlnet_decl` | `decl.yml` next to the inventory | the declarations, on the controller |
| `wlnet_facts` | `facts.yml` next to the inventory | the merged facts, written by `collect-facts.yml` |
| `wlnet_binary` | `wlnet` next to the inventory | the binary installed on the machines |
| `wlnet_controller_binary` | `wlnet_binary` | the binary that compiles, if the controller needs another build |
| `wlnet_units` | `dist/systemd` of this repository | the systemd units |
| `wlnet_node` | the inventory name | per machine: its node in `decl.yml` |
| `wlnet_interface` | | per machine: `wlnet facts -interface` (not with `transport.link`) |
| `wlnet_underlay` | | per machine: `wlnet facts -underlay` (not with `transport.link`) |

There are no prebuilt binaries. Install one, static so it runs on any
distribution, next to the inventory:

```
CGO_ENABLED=0 GOBIN=$PWD go install github.com/osservatorionessuno/wlnet/cmd/wlnet@v0.1.0
```

This builds for the controller's system and architecture. When the
machines differ, build theirs with `GOOS` and `GOARCH` (`go build` in a
checkout of the tag) and set `wlnet_controller_binary` to the
controller's.

## What it does

`collect-facts.yml` installs wlnet where it is missing, runs
`wlnet facts` on each machine and merges the results into
`wlnet_facts`. For wlnet's own WireGuard link it passes `-genkey`: a
private key is created on the machine where missing and never leaves
it. Machines outside the run keep their entry, and machines no longer
declared lose theirs.

`deploy.yml` compiles each machine's files on the controller, installs
or upgrades the binary and units, copies the files in place, removes
those the compiler no longer writes (`wireguard.key` stays), and
reloads `wlnet` when anything changed. The first run enables and starts
`wlnet` and `wlnet-watch`. Each run except `--check` ends by showing
`wlnet check`'s findings, without failing on them.

Out of scope: container runtimes and workloads
([workloads](../../docs/workloads.md)), allowances in other firewalls
([adopting](../../docs/adopting.md#firewalls-already-on-the-machines))
and host-wide settings such as IPv6 forwarding.
