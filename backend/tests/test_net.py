import http.server
import threading

import pytest

from app import net
from app.api.common import csv_safe
from app.ingest.registry import safe_message

NO_DATABASE = True


@pytest.fixture
def server():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response({"/redirect": 302, "/limited": 403}.get(self.path, 200))
            if self.path == "/limited":
                self.send_header("X-RateLimit-Remaining", "0")
            if self.path == "/redirect":
                self.send_header("Location", "http://169.254.169.254/latest/meta-data")
            self.end_headers()
            self.wfile.write(b"x" * 5000)

        def log_message(self, *a):
            pass

    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s.server_port
    s.shutdown()


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "::1", "::ffff:10.0.0.1",
                                "100.64.0.1", "0.0.0.0", "fd00::1"])  # fmt: skip  # noqa: S104
def test_private_addresses_are_not_public(ip):
    assert not net._is_public(ip)


def test_private_target_is_blocked(server):
    with pytest.raises(net.BlockedAddress):
        net.fetch(f"http://127.0.0.1:{server}/", retries=1)


def test_name_that_resolves_to_a_private_address_is_blocked(server, monkeypatch):
    monkeypatch.setattr(net, "_addresses", lambda h, p: ["127.0.0.1"])
    with pytest.raises(net.BlockedAddress):
        net.fetch(f"http://feed.example.com:{server}/", retries=1)


def test_allowed_host_may_be_private_but_never_reach_metadata(server, monkeypatch):
    monkeypatch.setattr(net, "_addresses", lambda h, p: ["127.0.0.1"] if h == "allowed.internal" else [h])
    assert net.fetch(f"http://allowed.internal:{server}/", retries=1).status_code == 200
    with pytest.raises(net.FetchError):
        net.fetch(f"http://allowed.internal:{server}/redirect", retries=1)


def test_temporary_dns_failure_is_retried(server, monkeypatch):
    calls = []

    def flaky(host, port):
        calls.append(host)
        if len(calls) == 1:
            raise net.ResolveError("Cannot resolve")
        return ["127.0.0.1"]

    monkeypatch.setattr(net, "_addresses", flaky)
    monkeypatch.setattr(net.time, "sleep", lambda s: None)
    assert net.fetch(f"http://allowed.internal:{server}/", retries=2).status_code == 200


def test_size_limit(server, monkeypatch):
    monkeypatch.setattr(net, "_addresses", lambda h, p: ["127.0.0.1"])
    with pytest.raises(net.FetchError, match="exceeds"):
        net.fetch(f"http://allowed.internal:{server}/", retries=1, max_bytes=1000)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://x", "http://user:pw@example.com/", "//x"])
def test_bad_urls(url):
    with pytest.raises(net.FetchError):
        net.check_url(url)


def test_errors_never_contain_the_key():
    assert "abc123secret" not in safe_message(net.FetchError("GET https://x/abc123secret/ failed"), "abc123secret")


def test_csv_formula_injection():
    assert csv_safe("=cmd|' /C calc'!A0").startswith("'=") and csv_safe(-5) == "-5"


def test_rate_limit_is_not_reported_as_bad_credentials(server, monkeypatch):
    monkeypatch.setattr(net, "_addresses", lambda h, p: ["127.0.0.1"])
    with pytest.raises(net.FetchError, match="rate limit"):
        net.fetch(f"http://allowed.internal:{server}/limited", retries=1)
