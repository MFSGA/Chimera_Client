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
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    secret = secrets.token_hex(24)
    config = root / "test.yaml"
    config.write_text(f"""external-controller: 127.0.0.1:{port}
secret: "{secret}"
mcp: true
mode: rule
ipv6: false
dns:
  enable: true
  default-nameserver: [127.0.0.1]
  nameserver: ['udp://127.0.0.1:53535']
rules: ['MATCH,DIRECT']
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

    core = start(str(Path(sys.argv[1]).resolve()), "-d", str(root), "-c", str(config))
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
    call("get_status")
    privacy = call("inspect_dns_privacy")
    assert privacy["directPlaintext"] > 0 and "127.0.0.1" not in json.dumps(privacy)
    assert call("check_leaks")["dnsPrivacy"] == privacy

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
    if not __debug__ or len(sys.argv) != 2:
        sys.exit("Run without -O: python3 tools/mcp_codex_smoke.py /path/to/clash-rs")
    signal.signal(signal.SIGALRM, expire)
    signal.alarm(90)
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        run(Path(tmp), stack)
