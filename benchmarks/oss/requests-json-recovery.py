"""Exercise JSON error recovery in a batch client over actual loopback HTTP."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys
from threading import Thread

import requests


class PartnerAPI(BaseHTTPRequestHandler):
    def do_GET(self):
        payloads = {
            "/batch/ready": ('{"state":"ready"}', None),
            "/batch/invalid-with-charset": ('{"state":', "text/plain; charset=utf-16"),
            "/batch/invalid": ('{"state":', None),
        }
        if self.path not in payloads:
            self.send_error(404)
            return
        text, content_type = payloads[self.path]
        body = text.encode("utf-16")
        self.send_response(200)
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def read_batch(session, base, path, encoding):
    response = session.get(f"{base}/batch/{path}", timeout=3)
    assert response.status_code == 200 and response.encoding == encoding
    try:
        return response.json()
    except requests.exceptions.JSONDecodeError as exc:
        assert isinstance(exc, requests.exceptions.RequestException)
        return {"state": "invalid-response"}


def main():
    with HTTPServer(("127.0.0.1", 0), PartnerAPI) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with requests.Session() as session:
                session.trust_env = False
                assert read_batch(session, base, "ready", None) == {"state": "ready"}
                invalid = {"state": "invalid-response"}
                assert read_batch(session, base, "invalid-with-charset", "utf-16") == invalid
                try:
                    result = read_batch(session, base, "invalid", None)
                except json.JSONDecodeError as exc:
                    assert type(exc) is json.JSONDecodeError and exc.doc == '{"state":'
                    print("malformed-json-escaped-recovery")
                    sys.exit(10)
                assert result == invalid
                # A healthy batch can still be read after handling the bad response.
                assert read_batch(session, base, "ready", None) == {"state": "ready"}
        finally:
            server.shutdown()
            thread.join()
    print("PASS")


if __name__ == "__main__":
    main()
