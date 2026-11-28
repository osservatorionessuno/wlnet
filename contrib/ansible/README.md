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
shows what one would change. After the first deploy, run `wlnet check`
on each machine: the first start reports a partial failure only in the
journal, and leaves it to the watcher to retry.

## Inventory

The machines are in the group `wlnet`, named as the nodes in `decl.yml`
([example](inventory.example.yml)).

## Variables

| variable | default | |
|---|---|---|
| `wlnet_decl` | `decl.yml` next to the inventory | the declarations, on the controller |
| `wlnet_facts` | `facts.yml` next to the inventory | the merged facts, written by `collect-facts.yml` |
| `wlnet_binary` | `wlnet` next to the inventory | the binary installed on the machines |
| `wlnet_controller_binary` | `wlnet_binary` | the binary that compiles, if the controller needs another build |
| `wlnet_units` | `dist/systemd` of this repository | the systemd units |
| `wlnet_interface` | | per machine: `wlnet facts -interface` |
| `wlnet_underlay` | | per machine: `wlnet facts -underlay` |

There are no prebuilt binaries: build one from a release tag
(`CGO_ENABLED=0 go build ./cmd/wlnet`).

## What it does

`collect-facts.yml` installs wlnet where it is missing, runs
`wlnet facts -genkey` on each machine and merges the results into
`wlnet_facts`. A WireGuard private key is
created on the machine where missing and never leaves it. Machines outside the run
keep their entry, and machines no longer declared lose theirs.

`deploy.yml` compiles each machine's files on the controller, installs
or upgrades the binary and units, copies the files in place, removes
those the compiler no longer writes (`wireguard.key` stays), and
reloads `wlnet` when anything changed. The first run enables and starts
`wlnet` and `wlnet-watch`.

Out of scope: container runtimes and workloads
([workloads](../../docs/workloads.md)), allowances in other firewalls
([adopting](../../docs/adopting.md#firewalls-already-on-the-machines))
and host-wide settings such as IPv6 forwarding.
