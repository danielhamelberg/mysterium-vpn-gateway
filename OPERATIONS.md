# Operate and verify the gateway

Start with the [quick start](README.md#run-it). The shell examples work from the checkout with Docker Compose on a supported Linux amd64 engine, including Docker Desktop configured for Linux containers. Python is needed on the host for the test scripts.

## Set location and timing

Copy `.env.example` to `.env` and edit the values. The client always requests residential exits.

| Variable | Default | Effect |
|---|---|---|
| `VPN_COUNTRY` | `NL` | Starting country for a fresh volume |
| `VPN_CITY` | empty | Initial city filter, cleared when falling back to another country |
| `VPN_FALLBACK_COUNTRIES` | `NL,DE,BE` | Preferred countries in order |
| `VPN_ALLOW_OTHER_COUNTRIES` | `true` | Append other available residential countries in alphabetical order |
| `VPN_HEALTH_INTERVAL` | `30` | Seconds between health probes |
| `VPN_ROTATION_INTERVAL` | `0` | Seconds between scheduled rotations. Zero disables them. |

For the staged regional QA check, set `VPN_FALLBACK_COUNTRIES=NL,DE` and `VPN_ALLOW_OTHER_COUNTRIES=false` to limit automatic fallback to those two countries. Explicit commands can override the current target. The last accepted country and IP persist, so changing the initial country in `.env` affects a fresh volume. To change the current target, use `vpnctl rotate --country DE`.

Run `docker compose exec -T vpn vpnctl countries` for current residential availability. Run `docker compose exec -T vpn vpnctl status --json` to see the requested target, accepted location, readiness and attempt results. A successful first connection establishes the baseline. Later connects and rotations require a different observed IP.

## Attach the QA workload

Replace the example workload image or command and retain these Compose settings.

```yaml
network_mode: service:vpn
user: '10000:10000'
cap_drop: [ALL]
security_opt: [no-new-privileges:true]
volumes:
  - ./resolv.conf:/etc/resolv.conf:ro
depends_on:
  vpn:
    condition: service_healthy
    restart: true
```

Give the workload only the VPN namespace and its own application mounts. UID 10001 belongs to the gateway's candidate probe. The example uses UID 10000 and requires outbound IPv4 only. Leave the gateway's state and control socket private to the gateway. The gateway needs `NET_ADMIN` for routing and firewall rules, and `SETUID` and `SETGID` to launch a restricted probe. The Compose file uses standard container networking.

Explicit resolver addresses in `resolv.conf` keep workload DNS on WireGuard. The firewall blocks Docker's loopback DNS address before Docker translates it, and drops IPv6. The root control process resolves provider domains over the ordinary Docker network so it can recover a lost tunnel.

## Read faults and recover

| Status | What to do |
|---|---|
| `needs_auth` | Run `docker compose exec vpn vpnctl auth` and approve in the browser, then request `connect`. |
| `account_error` | Check the subscription and residential access, then request `connect`. |
| `rotation_exhausted` | Read `attempts` and availability. The gateway stays blocked. With recovery enabled it retries after five minutes. |
| Controller unavailable on startup | Inspect `docker compose logs vpn` and verify the Linux engine supports WireGuard and nftables. |
| Pinned Debian package unavailable at build time | Review and deliberately update the package lock with the base image. A failed pin prevents an implicit dependency change. |

The controller stops a rotation after the available candidates or a ten-minute deadline. It waits at least 60 seconds after a reported rate limit, within that deadline, because the pinned CLI does not expose the HTTP retry header. A health probe failure blocks workload traffic immediately. Three consecutive failures trigger rotation. The firewall permission expires after 75 seconds by default if the controller stops renewing it.

```sh
docker compose exec vpn vpnctl disconnect
docker compose exec vpn vpnctl connect
```

An explicit disconnect disables automatic recovery and persists across restart. In order, the commands above stop and resume the tunnel. To update the gateway, use `docker compose down`, rebuild, and start `vpn` again. Once it is ready, start the workload. Recreate both services when replacing the gateway so the workload joins the current network namespace. The ordinary `down` command preserves the named credential and state volume.

## Verify

```sh
python -m unittest discover -s tests -v
docker compose config --quiet
python tests/network_acceptance.py
```

The network suite creates uniquely named fixtures, establishes a real kernel WireGuard handshake and removes its resources when done. Two additional scripts, `tests/live_acceptance.py` and `tests/lifecycle_acceptance.py`, use an authenticated, operator-owned deployment and change its connection. Their local receipts include checks and IP hashes. Review the [public evidence notes](evidence/README.md) before sharing any new live receipt.

The controller serializes local commands over a root-owned Unix socket and the adapter accepts a restricted WireGuard configuration. It rejects hook directives, assigns its own routing table and firewall mark, and normalizes the provider's near-full IPv4 route lists. The workload and candidate probe use kernel routing, while the controller decides when the firewall should permit ordinary workload traffic. See the [package and source pins](evidence/provenance.json).
