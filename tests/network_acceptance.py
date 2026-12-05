"""Run isolated Linux/WireGuard acceptance tests on the current Docker engine.

Only unique myst-test-* resources owned by this invocation are removed.
No provider account, Docker socket mount, host networking or privileged container.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "mysterium-gateway:network-test"
FIXTURE = "/opt/vpn/tests/net_fixture.py"


def docker(*args, check=True, timeout=60):
    result = subprocess.run(["docker", *args], text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        # No private keys are passed to commands or printed by fixture commands.
        raise RuntimeError(f"docker command failed: {result.stderr[-1500:]}")
    return result.stdout.strip()


def helper(container, *args, uid="0"):
    return json.loads(docker("exec", "--user", uid, container, "python3", FIXTURE, *args))


def wait_file(container, filename):
    for _ in range(100):
        result = subprocess.run(["docker", "exec", container, "test", "-f", filename], capture_output=True)
        if result.returncode == 0:
            return
        time.sleep(0.1)
    raise RuntimeError("fixture startup failed: " + docker("logs", container, check=False)[-1000:])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args()
    prefix = "myst-test-" + uuid.uuid4().hex[:10]
    network, peer, gateway = prefix + "-net", prefix + "-peer", prefix + "-gateway"
    results = []
    resources = []

    def check(name, condition, detail=None):
        result = {"case": name, "passed": bool(condition)}
        if detail is not None:
            result["detail"] = detail
        results.append(result)
        if not condition:
            raise AssertionError(name)

    try:
        if not arguments.skip_build:
            docker("build", "--target", "test", "-t", IMAGE, str(ROOT), timeout=600)
        docker("network", "create", network)
        resources.append(("network", network))
        for name, command in ((peer, "serve-peer"), (gateway, "serve-gateway")):
            docker("run", "-d", "--name", name, "--network", network, "--cap-drop", "ALL",
                   "--cap-add", "NET_ADMIN", "--cap-add", "SETUID", "--cap-add", "SETGID",
                   "--security-opt", "no-new-privileges:true", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
                   "--sysctl", "net.ipv6.conf.default.disable_ipv6=0", "--entrypoint", "python3", IMAGE,
                   FIXTURE, command)
            resources.append(("container", name))
        wait_file(peer, "/tmp/fixture-public")
        wait_file(gateway, "/tmp/fixture-ready")
        peer_ip = json.loads(docker("inspect", peer))[0]["NetworkSettings"]["Networks"][network]["IPAddress"]
        peer_public = docker("exec", peer, "cat", "/tmp/fixture-public")
        check("ipv6_fixture_reachable_before_firewall", helper(gateway, "ipv6", uid="10000")["ok"])
        client_public = helper(gateway, "init-gateway", peer_ip, peer_public)["public_key"]
        docker("exec", peer, "wg", "set", "wg0", "peer", client_public, "allowed-ips", "10.77.0.2/32")
        check("workload_blocked_before_readiness", not helper(gateway, "http", "http://10.77.0.1:443", uid="10000")["ok"])
        probe = helper(gateway, "http", "http://10.77.0.1:443", uid="10001")
        check("candidate_probe_uses_wireguard", probe.get("ok") and probe.get("body") == "10.77.0.2")
        check("real_wireguard_handshake", helper(gateway, "handshake")["handshake"])
        helper(gateway, "allow", "60")
        response = helper(gateway, "http", "http://10.77.0.1:443", uid="10000")
        check("ready_workload_uses_wireguard", response.get("ok") and response.get("body") == "10.77.0.2")
        check("workload_dns_through_wireguard", helper(gateway, "dns", "10.77.0.1", "fixture.test", uid="10000")["ok"])
        check("docker_dns_available_for_control", helper(gateway, "dns", "127.0.0.11", peer)["ok"])
        check("docker_dns_bypass_blocked", not helper(gateway, "dns", "127.0.0.11", peer, uid="10000")["ok"])
        check("ipv6_blocked_with_live_listener", not helper(gateway, "ipv6", uid="10000")["ok"])
        docker("exec", gateway, "ip", "rule", "add", "priority", "105", "uidrange", "10000-10000", "lookup", "main")
        check("firewall_blocks_direct_egress_despite_bad_route", not helper(gateway, "http", f"http://{peer_ip}:443", uid="10000")["ok"])
        docker("exec", gateway, "ip", "rule", "del", "priority", "105")
        process = subprocess.Popen(["docker", "exec", "-i", "--user", "10000", gateway,
                                    "python3", FIXTURE, "persistent"], text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            first = json.loads(process.stdout.readline())
            check("established_connection_before_block", first.get("established"))
            helper(gateway, "block")
            stdout, stderr = process.communicate("continue\n", timeout=10)
            result = json.loads(stdout)
            check("established_connection_blocked_during_rotation", result.get("before") and not result.get("after"))
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)
        check("dns_blocked_during_rotation", not helper(gateway, "dns", "10.77.0.1", "fixture.test", uid="10000")["ok"])
        helper(gateway, "allow", "2")
        check("short_readiness_lease_initially_active", helper(gateway, "ready")["ready"])
        time.sleep(2.3)
        check("readiness_lease_expires_without_controller", not helper(gateway, "ready")["ready"])
        check("expired_lease_blocks_workload", not helper(gateway, "http", "http://10.77.0.1:443", uid="10000")["ok"])
        helper(gateway, "allow", "60")
        helper(gateway, "reinitialize")
        check("process_reinitialization_closes_readiness", not helper(gateway, "ready")["ready"])
        check("process_reinitialization_blocks_workload", not helper(gateway, "http", "http://10.77.0.1:443", uid="10000")["ok"])
        helper(gateway, "allow", "60")
        docker("exec", gateway, "ip", "link", "del", "mvpn-fixture")
        check("removed_tunnel_cannot_fall_back_direct", not helper(gateway, "http", f"http://{peer_ip}:443", uid="10000")["ok"])
        report = {"scope": "isolated Linux nftables and real WireGuard fixture; not live Mysterium acceptance",
                  "passed": True, "cases": results,
                  "generated_at": datetime.now(timezone.utc).isoformat(),
                  "tested_image_id": json.loads(docker("image", "inspect", IMAGE))[0]["Id"],
                  "tested_firewall_sha256": docker("exec", gateway, "python3", "-c",
                    "import hashlib; print(hashlib.sha256(open('/opt/vpn/network.py','rb').read()).hexdigest())")}
    except Exception as error:
        report = {"scope": "isolated Linux networking fixture", "passed": False,
                  "cases": results, "error": str(error)}
    finally:
        for kind, name in reversed(resources):
            docker("rm", "-f", name, check=False) if kind == "container" else docker("network", "rm", name, check=False)
    if arguments.output:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
