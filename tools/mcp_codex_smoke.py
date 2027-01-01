"""Exercise an isolated Chimera instance using the real Codex CLI. No model calls."""

import http.client
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlencode, urlsplit


def run(root, stack):
    context_test = "--context" in sys.argv
    extra, extra_rules, dns_port = "", "", 53535
    if context_test:
        # Answer only synthetic .test questions on loopback. Reserve a
        # non-listening port so a successful lookup still fails to connect.
        dns = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        dns.bind(("127.0.0.1", 0))
        dns.settimeout(5)
        dns_port = dns.getsockname()[1]
        closed = stack.enter_context(socket.socket())
        closed.bind(("127.0.0.1", 0))
        extra_rules = "  - DOMAIN,empty.test,DIRECT\n  - IP-CIDR,127.0.0.0/8,DIRECT\n"
    with socket.socket() as controller:
        controller.bind(("127.0.0.1", 0))
        port = controller.getsockname()[1]
        if context_test:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                proxy = sock.getsockname()
            extra = f"socks-port: {proxy[1]}\nfind-process-mode: always\n"
    base = f"http://127.0.0.1:{port}"
    secret = secrets.token_hex(24)
    config = root / "test.yaml"
    config.write_text(f"""external-controller: 127.0.0.1:{port}
secret: "{secret}"
mcp: true
mode: rule
{extra}ipv6: false
dns:
  enable: true
  default-nameserver: [127.0.0.1]
  nameserver: ['udp://127.0.0.1:{dns_port}']
proxy-groups:
  - name: AI
    type: select
    proxies: [DIRECT]
rules:
  - DOMAIN,untouched.example,DIRECT
{extra_rules}  - MATCH,DIRECT
""")
    home = root / "codex"
    home.mkdir()
    (home / "config.toml").write_text(f"""mcp_oauth_credentials_store = "file"
check_for_update_on_startup = false
[mcp_servers.chimera_test]
url = "{base}/mcp"
""")
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(root),
        "CODEX_HOME": str(home),
        "NO_PROXY": "127.0.0.1,localhost",
        "TERM": "dumb",
    }

    def start(*args):
        p = subprocess.Popen(
            args,
            env=env,
            cwd=root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        def stop():
            if p.poll() is None:
                p.kill()
            p.wait()

        stack.callback(stop)
        return p

    def request(path, **fields):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request(
            "POST" if fields else "GET",
            path,
            urlencode(fields) if fields else None,
            {"Content-Type": "application/x-www-form-urlencoded", "Origin": base},
        )
        r = c.getresponse()
        data = r.read().decode()
        c.close()
        return r, data

    def launch():
        core = start(
            str(Path(sys.argv[1]).resolve()), "-d", str(root), "-c", str(config)
        )
        for _ in range(150):
            if core.poll() is not None:
                raise RuntimeError("core failed")
            try:
                if request("/.well-known/oauth-authorization-server")[0].status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.05)
        else:
            raise RuntimeError("controller not ready")
        print("ready", flush=True)
        return core

    core = launch()

    def restart():
        nonlocal core
        core.kill()
        core.wait()
        core = launch()

    login = start(
        "codex",
        "mcp",
        "login",
        "--no-browser",
        "--scopes",
        "chimera:read,chimera:operate",
        "chimera_test",
    )
    for line in login.stdout:
        if base + "/oauth/authorize?" in line:
            url = line[line.index(base) :].strip()
            break
    else:
        raise RuntimeError("no local OAuth request")
    r, html = request(url[len(base) :])
    rid = re.search(r'name="request_id"\s+value="([^"]+)"', html)
    assert rid and 'name="operate"' in html, r.status
    r, _ = request(
        "/oauth/authorize",
        request_id=rid.group(1),
        action="approve",
        operate="yes",
        labels="yes" if context_test else "no",
        secret=secret,
    )
    callback = r.getheader("Location")
    assert callback and urlsplit(callback).hostname in ("localhost", "127.0.0.1")
    login.communicate(callback + "\n", timeout=15)
    assert login.returncode == 0, "login failed"
    print("login ok", flush=True)
    server = start("codex", "app-server")

    def rpc(method, params):
        server.stdin.write(
            json.dumps({"id": 1, "method": method, "params": params}) + "\n"
        )
        server.stdin.flush()
        for line in server.stdout:
            if not line.startswith("{"):
                continue
            resp = json.loads(line)
            if resp.get("id") == 1:
                assert "result" in resp, (
                    method,
                    resp.get("error", {}).get("message", "")[:120],
                )
                return resp["result"]
        raise RuntimeError(method)

    rpc(
        "initialize",
        {
            "clientInfo": {"name": "test", "title": "test", "version": "1"},
            "capabilities": {"experimentalApi": True},
        },
    )
    server.stdin.write('{"method":"initialized"}\n')
    server.stdin.flush()
    thread = rpc(
        "thread/start",
        {
            "ephemeral": True,
            "cwd": str(root),
            "approvalPolicy": "never",
            "sandbox": "read-only",
        },
    )["thread"]["id"]
    servers = rpc("mcpServerStatus/list", {"threadId": thread})["data"]
    info = next(item for item in servers if item["name"] == "chimera_test")
    print("tools", len(info["tools"]), info["authStatus"], flush=True)

    def call(tool, **args):
        result = rpc(
            "mcpServer/tool/call",
            {
                "threadId": thread,
                "server": "chimera_test",
                "tool": tool,
                "arguments": args,
            },
        )
        assert not result.get("isError"), tool
        print(tool, "ok", flush=True)
        return result["structuredContent"]

    assert {"inspect_dns_privacy", "prepare_restore", "prepare_action"} <= set(
        info["tools"]
    )

    def approve(plan):
        # Only this newly spawned loopback fixture, never a user controller.
        path = "/mcp/actions/" + plan["actionId"]
        assert plan["approvalUrl"] == base + path
        response, body = request(path, secret=secret)
        assert response.status == 200
        assert request(path, secret=secret)[0].status == 409
        result = json.loads(body)
        assert call("action_status", action_id=plan["actionId"]) == result
        return result

    def plan(**action):
        return call("prepare_action", action=action)

    original = config.read_bytes()

    if context_test:
        for name, expected in (
            (b"empty.test", "nx_domain"),
            (b"closed.test", "addresses"),
        ):
            with socket.create_connection(proxy, timeout=5) as client:
                client.sendall(b"\x05\x01\x00")
                with client.makefile("rb") as incoming:
                    assert incoming.read(2) == b"\x05\x00"
                client.sendall(
                    b"\x05\x01\x00\x03"
                    + bytes([len(name)])
                    + name
                    + closed.getsockname()[1].to_bytes(2, "big")
                )
                packet, peer = dns.recvfrom(4096)
                end = packet.index(b"\0", 12) + 5
                q = packet[12:end]
                assert (
                    q.lower()
                    == bytes([len(name) - 5])
                    + name[:-5]
                    + b"\x04test\x00\x00\x01\x00\x01"
                )
                if expected == "nx_domain":
                    reply = b"\x81\x83\0\1\0\0\0\0\0\0" + q
                else:
                    reply = (
                        b"\x81\x80\0\1\0\1\0\0\0\0"
                        + q
                        + b"\xc0\x0c\0\1\0\1\0\0\0\x10\0\4\x7f\0\0\1"
                    )
                dns.sendto(packet[:2] + reply, peer)
                # SOCKS may acknowledge before dialing. Wait for the inbound
                # to close, then read the retained evidence once.
                client.settimeout(15)
                try:
                    while client.recv(32):
                        pass
                except ConnectionResetError:
                    pass
            state = call("list_connection_failures")
            events = state["attempts"]
            assert len(events) == (1 if expected == "nx_domain" else 2)
            ids = {"flow_id": events[0]["flowId"], "instance_id": state["instanceId"]}
            data = call("get_flow_context", **ids)
            facts = data["context"]
            # A query parameter cannot opt a public Controller GET into the
            # private MCP projection, even with a valid Controller token.
            http_conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            http_conn.request(
                "GET",
                f"/flows/{ids['flow_id']}?instanceId={ids['instance_id']}&include_labels=true",
                headers={"Authorization": f"Bearer {secret}"},
            )
            public = http_conn.getresponse()
            assert public.status == 200 and "context" not in json.loads(public.read())
            http_conn.request(
                "GET",
                "/__mcp/incident-history",
                headers={"Authorization": f"Bearer {secret}"},
            )
            assert http_conn.getresponse().status == 404
            http_conn.close()
            impact = call("analyze_app_impact", **ids)
            assert impact["total"]["dialFailed"] == 1
            assert impact["total"]["targetDnsWithoutAddresses"] == int(
                expected == "nx_domain"
            )
            assert impact["anchorProcessKey"] == facts["process"].get("key")
            assert name.decode() not in json.dumps(impact)
            target = facts["dns"]["target"]
            assert target["a"] == expected
            assert target["stages"]["rule" if expected == "addresses" else "outbound"]
            assert target["completedExchanges"] == 1
            assert "name" not in facts["process"] and "127.0.0.1" not in json.dumps(
                data
            )
            assert name.decode() not in json.dumps(data)
            assert facts["flowPath"]["status"] == "unobserved"
            labeled = call("get_flow_context", **ids, include_labels=True)["context"]
            if facts["process"]["status"] == "observed":
                assert labeled["process"]["key"] == facts["process"]["key"]
                if sys.platform.startswith("linux"):
                    assert "name" not in labeled["process"]
                    assert labeled["process"]["labelStatus"] == "anonymous_only"
                else:
                    assert "/" not in labeled["process"]["name"]
            result = call("diagnose_failure", **ids)
            assert result["repairCheck"]["serviceVerified"] is False
            assert result["correlation"]["dns"]["target"]["a"] == expected
            print("result", expected, result["nextStep"], flush=True)
            assert result["nextStep"] in (
                ("verify_target_name_and_dns_policy",)
                if expected == "nx_domain"
                else (
                    "check_transport_after_resolution",
                    "check_destination_availability",
                )
            )

        # Negative control. Resetting DNS cannot open this IP-only listener.
        # Observe a failed attempt, an approved operation and a later retry,
        # verifying that neither ordering nor a reply is treated as causation.
        def dial_loopback(client):
            client.sendall(b"\x05\x01\x00")
            with client.makefile("rb") as incoming:
                assert incoming.read(2) == b"\x05\x00"
            client.sendall(
                b"\x05\x01\x00\x01\x7f\0\0\1"
                + closed.getsockname()[1].to_bytes(2, "big")
                + b"x"
            )

        with socket.create_connection(proxy, timeout=18) as client:
            dial_loopback(client)
            try:
                while client.recv(32):
                    pass
            except ConnectionResetError:
                pass
        state = call("list_connection_failures")
        before = state["attempts"][0]["flowId"]
        instance = state["instanceId"]
        focus = {"instance_id": instance, "flow_id": before}
        change = plan(kind="flush_dns_cache")
        comparison = {"instance_id": instance, "before_flow_id": before}
        receipt = {"action_id": change["actionId"], **comparison}
        assert call("compare_repair_effect", **receipt)["status"] == "not_comparable"
        assert approve(change)["status"] == "dns_reset"
        waiting = call("compare_repair_effect", **receipt)
        assert waiting["status"] == "awaiting_retry" and not waiting["serviceVerified"]
        # A loopback opening lets an AI start from a live ID, without using
        # any of the host's actual flows or relying on OS process visibility.
        closed.listen(1)
        closed.settimeout(5)
        with socket.create_connection(proxy, timeout=5) as client:
            dial_loopback(client)
            with closed.accept()[0] as peer:
                peer.settimeout(5)
                assert peer.recv(1) == b"x"
                page = call("list_connections", limit=10)
                (live,) = page["connections"]
                current = call(
                    "get_flow_context",
                    flow_id=live["id"],
                    instance_id=page["instanceId"],
                )
                assert current["lifecycle"]["state"] == "active"
                assert current["context"]["process"].get("key") == live["processKey"]
                assert current["context"]["dns"]["target"]["resolution"] == "unobserved"
                peer.sendall(b"reply")
                with client.makefile("rb") as incoming:
                    assert incoming.read(10)[:2] == b"\x05\x00"
                    assert incoming.read(5) == b"reply"
                timeline = call("get_incident_timeline", **focus)
                events = timeline["events"]
                assert [e["atMs"] for e in events] == sorted(e["atMs"] for e in events)
                assert [e["flowId"] for e in events if e["type"] == "attempt"] == [
                    before,
                    live["id"],
                ]
                assert any(e.get("actionId") == change["actionId"] for e in events)
                assert "127.0.0.1" not in json.dumps(timeline)
                for args in [receipt, {"after_flow_id": live["id"], **comparison}]:
                    effect = call("compare_repair_effect", **args)
                    assert effect["status"] == "observed"
                    assert effect["before"]["dialFailed"] == 1
                    assert (
                        effect["after"]["opened"]
                        == effect["after"]["tcpWithReceivedData"]
                        == 1
                    )
                    assert effect["deltaDialFailureBasisPoints"] == -10000
                    assert (
                        not effect["serviceVerified"] and not effect["causalityProven"]
                    )
        assert config.read_bytes() == original
        return

    if "--intelligence" in sys.argv:
        first = call("watch_network", policy="observe")
        assert first["operationsPlan"]["readOnlyChecks"] == [] and not first["reset"]
        cursor = first["cursor"]
        current = call("watch_network", after=cursor, wait_seconds=1)
        assert not current["reset"]
        snapshot = call("diagnose_network")
        assert snapshot["operationsPlan"]["execution"] == "advisory_only"
        assert "operationHistory" in snapshot and "clusters" in snapshot

        target, control = "api.example", "untouched.example"
        rule = {"host": target, "via": "AI"}
        preview = call("plan_rule", rule=rule, controls=[control])
        assert preview["decision"] == "ready" and not preview["applied"]
        assert [row["changed"] for row in preview["cases"]] == [
            True,
            True,
            False,
            False,
        ]
        protected = call("plan_rule", rule={"host": control, "via": "AI"})
        assert protected["decision"] == "earlier_rule_wins"

        def first_hop(host, network="tcp"):
            return call("explain_route", target=host, network=network)["route"]["hops"][
                0
            ]["id"]

        baseline = first_hop(target)
        stable = first_hop(control)
        change = plan(kind="insert_rule", rule=rule)
        assert config.read_bytes() == original
        saved = approve(change)
        assert saved["status"] == "saved" and saved["reloadRequired"]
        assert first_hop(target) == baseline
        restart()
        assert call("watch_network", after=cursor)["reset"]
        for network in ("tcp", "udp"):
            assert first_hop(target, network) == preview["viaId"] != baseline
            assert first_hop(control, network) == stable
        version = call("list_config_versions")["versions"][0]
        assert version["versionId"] == saved["versionId"] and version["restorable"]
        undo = plan(kind="restore_version", version_id=version["versionId"])
        assert approve(undo)["status"] == "saved"
        assert config.read_bytes() == original
        restart()
        assert first_hop(target) == baseline and first_hop(control) == stable
        print(
            "PASS: advisory monitoring, exact TCP/UDP rule, approval, restart and byte-exact undo"
        )
        return

    if "--scenario" in sys.argv:
        # The evaluator chooses tools. This harness only simulates the fixture owner
        # for the exact disk operations in the scenario, never a real controller.
        print(
            "测试场景：检查本机 DNS 的明文风险，区分已观测出口与未知项。另将启动模式从 rule 改成 global，重启验证，再还原原版并重启复核。"
        )
        allowed = {
            "get_config",
            "get_status",
            "inspect_dns_privacy",
            "check_leaks",
            "list_config_versions",
            "prepare_action",
            "action_status",
        }
        print("tools", sorted(allowed), "fixture commands: restart, finish", flush=True)
        saved = None
        seen = set()
        for line in sys.stdin:
            req = json.loads(line)
            name = req["tool"]
            args = req.get("arguments", {})
            if name == "finish":
                assert {"privacy", "changed", "restored", "listed"} <= seen
                assert config.read_bytes() == original
                print("PASS: agent scenario")
                return
            if name == "restart":
                restart()
                continue
            assert name in allowed
            if name == "prepare_action":
                expected = (
                    {"kind": "persist_config", "mode": "global"}
                    if saved is None
                    else {"kind": "restore_version", "version_id": saved}
                )
                assert args == {"action": expected}
                proposal = call(name, **args)
                assert proposal["before"]["field"] == "mode"
                assert proposal["before"]["to"] == (
                    "global" if saved is None else "rule"
                )
                result = approve(proposal)
                assert result["status"] == "saved"
                saved = saved or result["versionId"]
            else:
                result = call(name, **args)
                if name in {"inspect_dns_privacy", "check_leaks"}:
                    seen.add("privacy")
                if name == "list_config_versions" and saved:
                    seen.add("listed")
                if name == "get_config" and saved:
                    if result["mode"] == "global":
                        seen.add("changed")
                    if result["mode"] == "rule" and "changed" in seen:
                        seen.add("restored")
            assert secret not in json.dumps(result)
            print(json.dumps(result), flush=True)
        raise RuntimeError("incomplete scenario")

    call("get_status")
    privacy = call("inspect_dns_privacy")
    assert privacy["directPlaintext"] > 0 and "127.0.0.1" not in json.dumps(privacy)
    assert call("check_leaks")["dnsPrivacy"] == privacy

    def version_cycle():
        change = plan(kind="persist_config", mode="global")
        assert config.read_bytes() == original
        saved = approve(change)
        assert saved["status"] == "saved" and saved["reloadRequired"]
        assert call("get_config")["mode"] == "rule"
        restart()
        assert call("get_config")["mode"] == "global"
        recent = call("list_config_versions")["versions"][0]
        assert recent["versionId"] == saved["versionId"] and recent["restorable"]
        undo = plan(kind="restore_version", version_id=recent["versionId"])
        assert approve(undo)["status"] == "saved"
        assert config.read_bytes() == original
        restart()
        assert call("get_config")["mode"] == "rule"
        print("PASS: save, restart, version discovery, byte-exact recovery and restart")

    version_cycle()
    for field, action in [
        ("mode", {"kind": "set_mode", "mode": "direct"}),
        ("ipv6", {"kind": "update_config", "ipv6": True}),
    ]:
        before = call("get_config")[field]
        change = plan(**action)
        assert call("get_config")[field] == before
        assert approve(change)["status"] == "verified"
        assert call("get_config")[field] == action[field]
        restore = call("prepare_restore", action_id=change["actionId"])
        assert approve(restore)["status"] == "verified"
        assert call("get_config")[field] == before
    change = plan(kind="set_mode", mode="direct")
    assert approve(change)["status"] == "verified"
    restore = call("prepare_restore", action_id=change["actionId"])
    assert approve(plan(kind="set_mode", mode="global"))["status"] == "verified"
    assert approve(restore)["status"] == "unverified"
    assert call("get_config")["mode"] == "global"
    assert "mode: rule" in config.read_text() and "ipv6: false" in config.read_text()
    print("PASS: OAuth, DNS privacy, mode and IPv6 restore, stale restore rejection")


def expire(*_):
    raise TimeoutError("Codex smoke test timed out")


if __name__ == "__main__":
    if (
        not __debug__
        or len(sys.argv) < 2
        or sys.argv[2:] not in ([], ["--scenario"], ["--intelligence"], ["--context"])
    ):
        sys.exit(
            "Run without -O: python3 tools/mcp_codex_smoke.py /path/to/clash-rs [--scenario | --intelligence | --context]"
        )
    signal.signal(signal.SIGALRM, expire)
    signal.alarm(300 if "--scenario" in sys.argv else 90)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        run(Path(tmp), stack)
