# Managed Edge

Ansible project that deploys and maintains the "Managed Edge" service stack — the set of edge-facing VMs (SSH gateways, MFT/Serv-U, monitoring) that sit between the internal network and the outside network. Playbooks target blank VMs and configure each service role independently.

## Roles
- **Gateway/network**: `sshd`, `haproxy`, `keepalived`, `ufw`, `fail2ban`, `mfa` (PAM 2FA, via git submodule), `rsyslog`, `chrony`
- **Certificates**: `lego` (ACME/Let's Encrypt-style cert issuance)
- **Service hosts**: `nginx`, `freeipa` client, `clamAV`, `serv-u`
- **Monitoring**: `checkmk`, `alloy`
- **Maintenance**: `update` role plus a scripted route-swap around updates for the MFT gateway

## Structure
- `playbooks/` — one playbook per service (`nginx`, `haproxy`, `certbot`, `clamav`, `gateways`, `serv-u`, `freeipa`, `monitoring/`, `misc/`)
- `inventories/` — separate inventories per environment: `dev`, `k8s`, `ceph`, `managed_edge`, `openstack`, `teststack`, `test-infra`
- `container/` — Dockerfiles and a docker-compose stack for running the Ansible controller and gateway containers locally

Requires `git submodule update --init` to pull in the `pam_2fa` submodule used by the `mfa` role.
