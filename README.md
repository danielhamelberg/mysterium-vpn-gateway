# Mysterium VPN for Docker workloads

**Switch the VPN exit. Verify the new route. Then let the workload send traffic again.**

This Docker Compose gateway runs the official Mysterium VPN client and gives a separate, unprivileged container a verified WireGuard connection. The gateway can change exits while the containers stay running. The workload waits behind a firewall while the new connection is checked.

**One use case:** A web team checks its own staging site from the Netherlands and Germany to confirm that the correct language and regional content appear. A separate QA container sends the requests through the gateway. The team can take measurements from the two regions without changing the route of the developer's desktop.

In a [recorded subscription run](evidence/live-acceptance.json), the Netherlands returned the same exit IP twice. The gateway tried Germany next, and a separate workload request confirmed the new public IPv4 address. The switch took **9.11 seconds** in that run, with the same gateway container. Country and residential classification come from Mysterium. The workload independently checked the public IP and that it changed.

## Run it

Use Docker Compose with a Linux amd64 engine that supports kernel WireGuard and nftables. A Mysterium VPN subscription with access to residential exits is required for the live connection.

```sh
git clone https://github.com/danielhamelberg/mysterium-vpn-gateway.git
cd mysterium-vpn-gateway
docker compose build vpn
docker compose up -d vpn
docker compose exec vpn vpnctl auth
```

Open the activation link in your browser and approve the connection within five minutes. Keep the link in your terminal. Credentials stay in the Compose project's gateway-only volume.

```sh
docker compose exec vpn vpnctl connect --country NL
docker compose up -d workload
docker compose exec vpn vpnctl status --json
docker compose exec -T workload curl -4 --fail --max-time 15 https://api.ipify.org
```

For the German check, request Germany and verify the actual accepted country in the JSON reply. If fallback selects another country, record that attempt as a missing German observation. The example workload prints its observed IP. Replace its command or image with your staging check while preserving the workload's network and privilege settings in [the operator guide](OPERATIONS.md).

```sh
docker compose exec vpn vpnctl rotate --country DE
docker compose exec vpn vpnctl status --json
```

Give an agent the repository URL and ask it to follow [AGENTS.md](AGENTS.md). The same commands work by hand. Docker Compose and your browser sign-in are the only operational entry points you need.

## What has to agree before traffic resumes

| Layer | What it establishes |
|---|---|
| **Intent** | One command requests a country and an optional city. The controller tries the requested country twice, then considers available fallback countries in order. |
| **Observation** | An unprivileged HTTPS probe uses the candidate WireGuard tunnel. Its public IPv4 must match the client's assignment and differ from the last verified exit when there is a baseline. |
| **Enforcement** | Linux routing and nftables keep the workload on WireGuard. An expiring firewall rule admits traffic through the verified interface. A separate path lets the gateway reach the provider to recover. |

Two unsuccessful attempts in a country trigger fallback. The default order is NL, DE, BE, then the remaining available residential countries. When no candidate passes within the attempt window, traffic stays blocked and the controller reports why. A rotation can interrupt existing connections. A later rotation can return an IP used before the immediately previous exit.

The [operator guide](OPERATIONS.md) covers country limits, DNS, restart behavior, troubleshooting, and test commands. [Evidence notes](evidence/README.md) distinguish unit tests, isolated networking checks, and observations from a live subscription.

## Optional Self-Infer graph

[The Self-Infer harness graph](harness/README.md) reviews the evidence from the same regional QA scenario. Two independent steps extract the gateway's assignment and the workload's observation. A final step receives those checked results and decides what the evidence supports. Each step has typed inputs and output checks. This read-only graph is optional and Docker handles every gateway operation.

Self-Infer's project site is planned for **selfinfer.com**, with GitHub Pages as the first host. While the site is in preparation, its public control-plane project is available on GitHub. [Graph-native agent control plane](https://github.com/danielhamelberg/graph-native-agent-control-plane)

The image downloads and verifies the unchanged official client. See the [pinned source and package provenance](evidence/provenance.json) and the [upstream client license](MYSTVPN-LICENSE).
