#!/usr/bin/env python3
"""Check the Linux runner with a prepared JDK and Spring Boot adapter."""
import argparse
import json
import socket
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("keyrun", type=Path)
    parser.add_argument("java_home", type=Path)
    parser.add_argument("adapter", type=Path)
    args = parser.parse_args()
    java_home = args.java_home.resolve()
    case = ROOT / "examples/crm-sync"
    expect = json.loads((case / "expect.json").read_text())
    def run(adapter: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(args.keyrun.resolve()), "--json", "test", str(case),
             "--adapter", str(adapter.resolve()), "--java-home", str(java_home)],
            capture_output=True, text=True, timeout=40,
        )

    spring = run(args.adapter)
    assert spring.returncode == 0, (spring.stdout, spring.stderr)
    assert json.loads(spring.stdout)["data"]["identitiesAfterEachSync"] == expect["identitiesAfterEachSync"]
    with tempfile.TemporaryDirectory() as temporary, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        directory = Path(temporary)
        sentinel = directory / "owner-canary.txt"
        sentinel.write_text("synthetic owner data")
        java = directory / "Probe.java"
        report = json.dumps({"identitiesAfterEachSync": expect["identitiesAfterEachSync"]})
        java.write_text(f"""
import java.net.*;
import java.nio.file.*;
import java.io.*;
class Probe {{
    public static void main(String[] args) throws Exception {{
        System.in.readAllBytes();
        if (Files.exists(Path.of({json.dumps(str(sentinel))})) || Files.isWritable(Path.of("/adapter.jar"))) {{
            System.exit(2);
        }}
        try (Socket socket = new Socket()) {{
            socket.connect(new InetSocketAddress("127.0.0.1", {listener.getsockname()[1]}), 1000);
            System.exit(3);
        }} catch (IOException blocked) {{
            System.out.println({json.dumps(report)});
        }}
    }}
}}
""")
        subprocess.run([str(java_home / "bin/javac"), str(java)], check=True, timeout=30)
        jar = directory / "probe.jar"
        subprocess.run([str(java_home / "bin/jar"), "--create", "--file", str(jar),
                        "--main-class", "Probe", "-C", str(directory), "Probe.class"], check=True, timeout=30)
        probe = run(jar)
        assert probe.returncode == 0, (probe.stdout, probe.stderr)
        listener.setblocking(False)
        try:
            connection, _ = listener.accept()
            connection.close()
        except BlockingIOError:
            pass
        else:
            raise AssertionError("adapter reached the host network")
    print("Linux replay passed with the host listener, owner test file, and adapter writes blocked.")


if __name__ == "__main__":
    main()
