#!/usr/bin/env python3
"""Exercise the compiled CLI against synthetic local services and a real owner TTY."""

import argparse
import base64
import concurrent.futures
import errno
import http.server
import json
import os
from pathlib import Path
import pty
import pwd
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import termios
import threading
import time
from contextlib import contextmanager
from urllib.parse import parse_qs

MASTER = "synthetic master phrase only"
TOKEN = "synthetic-bearer-token"
ROTATED = "synthetic-rotated-token"
API_KEY = "synthetic-api-key"
PASSWORD = "synthetic-user-password"
USER = "synthetic-app-user"
DB_PASSWORD = "synthetic-pg-password"
COOKIE = "synthetic-browser-session"
HUBSPOT_TOKEN = "synthetic-owner-only-hubspot-token"
HUBSPOT_REFERENCE = "9200456629102"
SENSITIVE = (MASTER, TOKEN, ROTATED, API_KEY, USER, PASSWORD, DB_PASSWORD, COOKIE, HUBSPOT_TOKEN, HUBSPOT_REFERENCE)


def no_secrets(data):
    assert all(value.encode() not in data for value in SENSITIVE), "secret reached an output boundary"


def interactive(command, answers):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(command[0], command)
    output = bytearray()
    offset = 0
    deadline = time.monotonic() + 30
    reaped = False

    def read_more():
        left = deadline - time.monotonic()
        assert left > 0 and select.select([fd], [], [], left)[0], "TTY test timed out"
        try:
            chunk = os.read(fd, 16_384)
            output.extend(chunk)
            return bool(chunk)
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            return False

    try:
        for label, answer, secret in answers:
            prompt = (label + ": ").encode()
            while output.find(prompt, offset) < 0:
                assert read_more(), f"CLI closed before prompt {label}"
            offset = output.index(prompt, offset) + len(prompt)
            if secret:
                while termios.tcgetattr(fd)[3] & termios.ECHO:
                    assert time.monotonic() < deadline, "TTY did not turn off echo"
                    time.sleep(0.004)
            os.write(fd, answer.encode() + b"\n")
        while read_more():
            pass
        _, status = os.waitpid(pid, 0)
        reaped = True
        no_secrets(output)
        replies = [json.loads(line) for line in output.splitlines() if line.startswith(b"{")]
        assert replies, "interactive command did not produce JSON"
        return os.waitstatus_to_exitcode(status), replies[-1]
    finally:
        os.close(fd)
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


def hidden(label, value):
    return label, value, True


def visible(label, value):
    return label, str(value), False


def json_command(command, expected):
    process = subprocess.run(command, capture_output=True, timeout=30)
    no_secrets(process.stdout + process.stderr)
    if not process.stdout:
        raise AssertionError(f"{command[-1]} returned no JSON, exit code {process.returncode}")
    result = json.loads(process.stdout)
    assert result["code"] == expected, result
    assert process.returncode == (0 if result["ok"] else 3 if expected == "approval_required" else 1), result
    return result


def certs(root):
    ca_conf = root / "ca.cnf"
    ca_conf.write_text("""[req]
    distinguished_name = dn
    x509_extensions = root
    prompt = no
    [dn]
    CN = Keyrun synthetic test CA
    [root]
    basicConstraints = critical,CA:TRUE
    keyUsage = critical,keyCertSign,cRLSign
    subjectKeyIdentifier = hash
    """)
    server_conf = root / "server.cnf"
    server_conf.write_text("""[req]
    distinguished_name = dn
    prompt = no
    [dn]
    CN = localhost
    [server]
    basicConstraints = critical,CA:FALSE
    keyUsage = digitalSignature,keyEncipherment
    extendedKeyUsage = serverAuth
    subjectAltName = DNS:localhost
    """)
    ca, ca_key = root / "ca.pem", root / "ca-key.pem"
    cert, key, csr = root / "cert.pem", root / "key.pem", root / "server.csr"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-config", str(ca_conf), "-keyout", str(ca_key), "-out", str(ca)],
                   check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-config", str(server_conf),
                    "-keyout", str(key), "-out", str(csr)], check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
                    "-CAcreateserial", "-days", "1", "-extfile", str(server_conf), "-extensions", "server",
                    "-out", str(cert)], check=True, capture_output=True)
    key.chmod(0o600)
    return ca, cert, key


@contextmanager
def https(cert, key):
    issued = {"bearer": TOKEN, "requests": [], "redirect": "", "form_valid": False, "verified": False}

    class Fixture(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def response(self, status, body="", **headers):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            for name, value in headers.items():
                self.send_header(name.replace("_", "-"), value)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            issued["requests"].append(self.path)
            auth = self.headers.get("Authorization")
            if self.path == "/user" and auth == f"Bearer {issued['bearer']}":
                return self.response(200, issued["bearer"], X_Reflected=issued["bearer"])
            if self.path == "/redirect" and auth == f"Bearer {issued['bearer']}":
                return self.response(302, Location=issued["redirect"])
            if self.path == "/api-key" and self.headers.get("X-Api-Key") == API_KEY:
                return self.response(200, API_KEY)
            basic = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
            if self.path == "/basic" and auth == f"Basic {basic}":
                return self.response(200, f"{USER} {PASSWORD}")
            if self.path == "/login":
                return self.response(200, '<input type="hidden" name="csrf" value="fixture-csrf">')
            if self.path == "/private" and self.headers.get("Cookie") == f"session={COOKIE}":
                issued["verified"] = True
                return self.response(200, COOKIE)
            return self.response(403, "denied")

        def do_POST(self):
            issued["requests"].append(self.path)
            body = self.rfile.read(int(self.headers["Content-Length"]))
            form = parse_qs(body.decode())
            if self.path == "/submit" and form == {"user": [USER], "pass": [PASSWORD], "csrf": ["fixture-csrf"]}:
                issued["form_valid"] = True
                return self.response(303, Location=issued["redirect"], Set_Cookie=f"session={COOKIE}; Secure; HttpOnly; Path=/")
            return self.response(403, "denied")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"https://localhost:{server.server_port}", issued
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def postgres(root, cert, key, enabled):
    if not enabled:
        yield None
        return
    for executable in ("initdb", "pg_ctl", "psql"):
        assert shutil.which(executable), f"Install PostgreSQL and add {executable} to PATH"
    db = root / "pg"
    subprocess.run(["initdb", "-D", str(db), "-U", "maintainer", "--auth-local=trust",
                    "--auth-host=scram-sha-256", "--no-locale"], check=True, capture_output=True)
    with socket.socket() as picker:
        picker.bind(("127.0.0.1", 0))
        port = picker.getsockname()[1]
    with (db / "postgresql.conf").open("a") as config:
        config.write(f"\nlisten_addresses = '127.0.0.1'\nport = {port}\nunix_socket_directories = '{root}'\n"
                     f"ssl = on\nssl_cert_file = '{cert}'\nssl_key_file = '{key}'\n")
    subprocess.run(["pg_ctl", "-D", str(db), "-l", str(root / "pg.log"), "-w", "start"], check=True, capture_output=True)
    psql = ["psql", "-h", str(root), "-p", str(port), "-U", "maintainer", "-d", "postgres", "-v", "ON_ERROR_STOP=1"]
    try:
        subprocess.run(psql, input=(f"CREATE ROLE fixture LOGIN PASSWORD '{DB_PASSWORD}';\n"
                                    "CREATE TABLE members (id int); INSERT INTO members VALUES (1), (2);\n"
                                    "GRANT SELECT, UPDATE ON members TO fixture;\n").encode(), check=True, capture_output=True)
        yield port, psql
    finally:
        subprocess.run(["pg_ctl", "-D", str(db), "-w", "-m", "immediate", "stop"], check=True, capture_output=True)


def http_setup(origin, ca, routes, auth, approval="n"):
    return [visible("Credential type (http, ssh, db, browser, hubspot)", "http"),
            visible("Require owner approval for every operation? [y/N]", approval),
            visible("HTTPS origin (example https://api.github.com)", origin),
            visible("Private CA certificate PEM file (blank for built-in public roots)", ca),
            *[answer for route in routes for answer in (
                visible("HTTP method (GET, HEAD, POST, PUT, PATCH, DELETE; blank to finish)", "GET"),
                visible("Exact HTTP path", route))],
            visible("HTTP method (GET, HEAD, POST, PUT, PATCH, DELETE; blank to finish)", ""),
            visible("Authentication (bearer, api-key, basic)", auth)]


def ipc(sock, value):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(sock))
        request = json.dumps(value).encode()
        client.sendall(struct.pack("!I", len(request)) + request)
        with client.makefile("rb") as connection:
            length = struct.unpack("!I", connection.read(4))[0]
            return json.loads(connection.read(length))


def run_suite(binary, pg_enabled, isolated):
    tmp = "/private/tmp" if os.uname().sysname == "Darwin" else "/tmp"
    with tempfile.TemporaryDirectory(prefix="kr-e2e-", dir=tmp) as temp:
        root = Path(temp)
        root.chmod(0o711)
        vault = root / "vault"
        sock = root / "delegate" / "agent.sock"
        command = [str(binary), "--vault-dir", str(vault), "--json"]

        def call(*args, expected):
            return json_command([*command, *args], expected)

        def owner(args, answers, expected, authenticate=True):
            prompts = ([hidden("Master password", MASTER)] if authenticate else []) + answers
            status, reply = interactive([*command, *args], prompts)
            assert status == (0 if reply["ok"] else 1) and reply["code"] == expected, reply
            return reply

        ca, cert, key = certs(root)
        with https(cert, key) as (origin, response), https(cert, key) as (other, outside), postgres(root, cert, key, pg_enabled) as pg:
            response["redirect"] = f"{other}/reflected"
            try:
                call("status", expected="uninitialized")
                owner(["init"], [hidden("New master password", MASTER), hidden("Confirm master password", MASTER)], "initialized", authenticate=False)
                owner(["add", "hubspot"], [visible("Credential type (http, ssh, db, browser, hubspot)", "hubspot"),
                    hidden("HubSpot contacts token", HUBSPOT_TOKEN)], "added")
                owner(["check", "hubspot"], [hidden("Known HubSpot contact ID (hidden)", HUBSPOT_REFERENCE),
                    visible("Allow one read of this HubSpot contact? [y/N]", "n")], "cli_error")
                owner(["capture", "hubspot", "contacts", "--case", "crm-sync"], [
                    hidden("One to four distinct HubSpot contact IDs, separated by spaces (hidden)", HUBSPOT_REFERENCE),
                    visible("Expect one row per account and contact after each of two syncs? [y/N]", "y"),
                    visible("Sync where the contact was missing (1 or 2)", 1),
                    visible("Failure report (exact or count)", "count"),
                    visible("Number of missing records", 1),
                    visible("Read 1 HubSpot contacts, keeping only phone equality? [y/N]", "n")], "cli_error")
                owner(["add", "github"], http_setup(origin, ca, ["/user", "/redirect"], "bearer") + [hidden("Bearer token", TOKEN)], "added")
                owner(["add", "api"], http_setup(origin, ca, ["/api-key"], "api-key", "y") + [
                    visible("API-key header (x-api-key, api-key, private-token)", "x-api-key"), hidden("API key", API_KEY)], "added")
                owner(["add", "basic"], http_setup(origin, ca, ["/basic"], "basic") + [
                    hidden("Username (hidden)", USER), hidden("Password (hidden)", PASSWORD)], "added")
                owner(["add", "untrusted"], http_setup(origin, "", ["/user"], "bearer") + [hidden("Bearer token", TOKEN)], "added")
                owner(["add", "staging"], [visible("Credential type (http, ssh, db, browser, hubspot)", "browser"),
                    visible("Require owner approval for every operation? [y/N]", "n"),
                    visible("HTTPS origin (example https://api.github.com)", origin),
                    visible("Private CA certificate PEM file (blank for built-in public roots)", ca),
                    visible("Login page GET path", "/login"), visible("Form POST path", "/submit"),
                    visible("Protected verification GET path (returns 2xx only when authenticated)", "/private"),
                    visible("Username form field", "user"), visible("Password form field", "pass"),
                    visible("Hidden CSRF field (blank if none)", "csrf"), visible("Session cookie name", "session"),
                    hidden("Username (hidden)", USER), hidden("Password (hidden)", PASSWORD)], "added")
                owner(["shortcut", "add", "deployment-check"], [visible("Credential alias", "api"), visible("Allowed route number", 1)], "shortcut_added")
                if pg:
                    port, psql = pg
                    owner(["add", "production-db"], [visible("Credential type (http, ssh, db, browser, hubspot)", "db"),
                        visible("Require owner approval for every operation? [y/N]", "n"),
                        visible("Server hostname or IP address", "localhost"), visible("Port [5432]", port),
                        visible("PostgreSQL database name", "postgres"),
                        visible("Private CA certificate PEM file (blank for built-in public roots)", ca),
                        visible("Action name (blank to finish)", "list-users"),
                        visible("Fixed PostgreSQL statement (read-only, no credentials)", "SELECT id FROM members ORDER BY id"),
                        visible("Action name (blank to finish)", "forbidden-write"),
                        visible("Fixed PostgreSQL statement (read-only, no credentials)", "UPDATE members SET id = 42 RETURNING id"),
                        visible("Action name (blank to finish)", ""), hidden("Username (hidden)", "fixture"),
                        hidden("Password (hidden)", DB_PASSWORD)], "added")
                uid = pwd.getpwnam("nobody").pw_uid
                owner(["isolate", "--agent-uid", str(uid), "--socket-dir", str(sock.parent)], [], "isolation_enabled")
                owner(["unlock"], [], "unlocked")
                assert call("status", expected="unlocked")["data"]["isolated_access"]
                assert len(call("list", expected="listed")["data"]["credentials"]) == (7 if pg else 6)
                call("request", "hubspot", "GET", "/user", expected="permission_denied")
                call("request", "github", "GET", "/user", expected="completed")
                call("request", "github", "POST", "/user", expected="permission_denied")
                call("request", "github", "GET", "/user?foo=bar", expected="permission_denied")
                call("request", "github", "GET", "/%2e/user", expected="permission_denied")
                call("request", "github", "GET", "/redirect", expected="operation_failed")
                call("request", "basic", "GET", "/basic", expected="completed")
                call("request", "untrusted", "GET", "/user", expected="operation_failed")
                try:
                    call("browser", "login", "staging", expected="authenticated")
                except AssertionError as error:
                    raise AssertionError(f"browser fixture paths {response['requests']}, form accepted {response['form_valid']}, session verified {response['verified']}") from error
                assert response["verified"]
                assert not outside["requests"], "a redirect destination was contacted"
                try:
                    ipc(sock, {"type": "status"})
                except (ConnectionResetError, BrokenPipeError, struct.error):
                    pass
                else:
                    raise AssertionError("delegated socket admitted a peer with the wrong UID")

                if isolated:
                    copy = root / "keyrun"
                    shutil.copyfile(binary, copy)
                    copy.chmod(0o755)
                    agent = ["sudo", "-n", "-u", "nobody", "--", str(copy), "--socket", str(sock), "--json"]
                    json_command([*agent, "request", "github", "GET", "/user"], "completed")
                    probe = """import json, socket, struct, sys
with socket.socket(socket.AF_UNIX) as client:
    client.connect(sys.argv[1])
    request = b'{"type":"lock"}'
    client.sendall(struct.pack('!I', len(request)) + request)
    with client.makefile('rb') as connection:
        length = struct.unpack('!I', connection.read(4))[0]
        assert json.loads(connection.read(length))['code'] == 'permission_denied'
with socket.socket(socket.AF_UNIX) as client:
    try:
        client.connect(sys.argv[2])
    except PermissionError:
        pass
    else:
        raise AssertionError('private owner socket admitted the agent UID')
"""
                    subprocess.run(["sudo", "-n", "-u", "nobody", "--", "/usr/bin/python3", "-c", probe,
                                    str(sock), str(vault / "control.sock")], check=True, timeout=10)
                    agent_id = json_command([*agent, "run", "deployment-check"], "approval_required")["data"]["id"]
                    call("approve", agent_id, expected="approved")
                    call("resume", agent_id, expected="approval_unavailable")
                    json_command([*agent, "resume", agent_id], "completed")

                if pg:
                    count = call("db", "production-db", "--action", "list-users", expected="completed")
                    assert count["data"] == {"row_count": 2}
                    call("db", "production-db", "--action", "forbidden-write", expected="operation_failed")
                    values = subprocess.run([*psql, "-Atc", "SELECT id FROM members ORDER BY id"], check=True, capture_output=True)
                    assert values.stdout == b"1\n2\n"
                approval = call("run", "deployment-check", expected="approval_required")["data"]["id"]
                call("resume", approval, expected="approval_required")
                assert call("approvals", expected="approvals")["data"][0]["alias"] == "api"
                call("approve", approval, expected="approved")
                with concurrent.futures.ThreadPoolExecutor(2) as pool:
                    attempts = [pool.submit(subprocess.run, [*command, "resume", approval], capture_output=True, timeout=20) for _ in range(2)]
                    outputs = []
                    for attempt in attempts:
                        result = attempt.result()
                        no_secrets(result.stdout + result.stderr)
                        outputs.append(json.loads(result.stdout)["code"])
                    assert sorted(outputs) == ["approval_unavailable", "completed"]
                denial = call("run", "deployment-check", expected="approval_required")["data"]["id"]
                call("deny", denial, expected="denied")
                call("resume", denial, expected="approval_unavailable")
                call("lock", expected="locked")
                assert not sock.exists()
                call("request", "github", "GET", "/user", expected="locked")
                owner(["rotate", "github"], [hidden("New bearer token", ROTATED)], "rotated")
                owner(["policy", "github"], [visible("Require owner approval for every operation? [y/N]", "n"),
                    visible("HTTP method (GET, HEAD, POST, PUT, PATCH, DELETE; blank to finish)", "GET"),
                    visible("Exact HTTP path", "/user"),
                    visible("HTTP method (GET, HEAD, POST, PUT, PATCH, DELETE; blank to finish)", "")], "policy_updated")
                response["bearer"] = ROTATED
                owner(["remove", "api"], [], "removed")
                owner(["settings", "--idle-seconds", "1", "--session-seconds", "3"], [], "settings_updated")
                owner(["unlock"], [], "unlocked")
                call("request", "github", "GET", "/user", expected="completed")
                call("run", "deployment-check", expected="permission_denied")
                call("request", "github", "GET", "/redirect", expected="permission_denied")
                expires = time.monotonic() + 5
                while True:
                    state = subprocess.run([*command, "status"], capture_output=True, check=True, timeout=3)
                    if json.loads(state.stdout)["code"] == "locked":
                        break
                    assert time.monotonic() < expires, "status incorrectly refreshed the idle session"
                    time.sleep(0.15)
                call("lock", expected="locked")
                owner(["settings", "--idle-seconds", "2", "--session-seconds", "3"], [], "settings_updated")
                owner(["unlock"], [], "unlocked")
                expires = time.monotonic() + 6
                completed = 0
                while True:
                    result = subprocess.run([*command, "request", "github", "GET", "/user"], capture_output=True, timeout=3)
                    no_secrets(result.stdout + result.stderr)
                    code = json.loads(result.stdout)["code"]
                    if code == "locked":
                        break
                    if code == "cli_error":
                        call("status", expected="locked")
                        break
                    assert code == "completed" and time.monotonic() < expires, "maximum lifetime extended during activity"
                    completed += 1
                    time.sleep(0.2)
                assert completed > 2, "approved operations did not refresh the idle timer"
                records = call("audit", "--limit", "100", expected="audit")["data"]
                assert any(record["outcome"] == "expired" for record in records)
                assert any(record["event"] == "rotate" for record in records)
                no_secrets((vault / "vault.kr").read_bytes() + (vault / "audit.jsonl").read_bytes())
                assert (vault / "vault.kr").stat().st_mode & 0o777 == 0o600
                print("CLI lifecycle, HTTP auth, browser form, approvals, redirect blocking, rotation and expiry passed")
                if pg:
                    print("TLS PostgreSQL row count and read-only transaction passed")
                if isolated:
                    print("Separate-UID delegation and owner-only access passed")
            finally:
                subprocess.run([*command, "lock"], capture_output=True, timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--postgres", action="store_true", help="start an ephemeral PostgreSQL TLS fixture")
    parser.add_argument("--isolation", action="store_true", help="requires passwordless sudo to the nobody UID")
    args = parser.parse_args()
    run_suite(args.binary.resolve(), args.postgres, args.isolation)


if __name__ == "__main__":
    main()
