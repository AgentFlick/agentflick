"""The ext_proc service behind a real Envoy, configured the way `ate-setup` configures Substrate's egress gateway.

Needs Docker and an Envoy image already on the machine (`docker pull envoyproxy/envoy:v1.34-latest`, or ENVOY_IMAGE); skipped otherwise.
The filter and the cluster are the ones of cmd/ate-setup/internal/steps/overlay.go (checked against the Substrate commit in gen/SUBSTRATE_COMMIT).
Two listeners stand for two actors: each sets the actor identity Substrate's CONNECT leg would have set from the actor's certificate.
"""

from __future__ import annotations

import asyncio
import http.client
import os
import shutil
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import grpc
import pytest

from agentflick.substrate import extproc
from agentflick.substrate.tests.control_plane import write_bundle
from agentflick.substrate.tests.simulator import CA, _pem
from agentflick.substrate.tests.test_extproc import KEYED, NAME, NS, Service

IMAGE = os.environ.get("ENVOY_IMAGE", "envoyproxy/envoy:v1.34-latest")
pytestmark = pytest.mark.skipif(
    not shutil.which("docker") or subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode != 0,
    reason=f"Docker or the image {IMAGE} is not there")

ACTORS = {10001: "buyer", 10002: "other"}
CONFIG = """
admin: {address: {socket_address: {address: 127.0.0.1, port_value: 9901}}}
static_resources:
  listeners:
%(listeners)s
  clusters:
  - name: origin
    type: STATIC
    load_assignment: {cluster_name: origin, endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: %(origin_ip)s, port_value: %(origin_port)s}}}}]}]}
  - name: additional_egress_ext_proc
    type: STRICT_DNS
    lb_policy: ROUND_ROBIN
    connect_timeout: 1s
    dns_lookup_family: V4_ONLY
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: {http2_protocol_options: {}}
    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        sni: pep
        common_tls_context:
          tls_params: {tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3}
          tls_certificates:
          - certificate_chain: {filename: /certs/client-chain.pem}
            private_key: {filename: /certs/client-key.pem}
          validation_context:
            trusted_ca: {filename: /certs/ca.pem}
            match_typed_subject_alt_names: [{san_type: DNS, matcher: {exact: pep}}]
    load_assignment:
      cluster_name: additional_egress_ext_proc
      endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: %(host)s, port_value: %(port)s}}}}]}]
"""
LISTENER = """
  - name: actor_%(port)s
    address: {socket_address: {address: 0.0.0.0, port_value: %(port)s}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.set_filter_state
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.set_filter_state.v3.Config
          on_new_connection:
          - object_key: dev.ate.actor.identity
            factory_key: envoy.string
            format_string: {text_format_source: {inline_string: "spiffe://substrate-actor.local/worker-for-actor/%(ns)s/%(name)s"}}
            shared_with_upstream: ONCE
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: actor_%(port)s
          route_config:
            virtual_hosts: [{name: all, domains: ["*"], routes: [{match: {prefix: "/"}, route: {cluster: origin}}]}]
          http_filters:
          - name: envoy.filters.http.ext_proc
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
              grpc_service: {envoy_grpc: {cluster_name: additional_egress_ext_proc}, timeout: 2s}
              failure_mode_allow: false
              message_timeout: 2s
              request_attributes: ["filter_state['dev.ate.actor.identity']"]
              processing_mode: {request_header_mode: SEND, response_header_mode: SKIP, request_body_mode: NONE, response_body_mode: NONE, request_trailer_mode: SKIP, response_trailer_mode: SKIP}
              mutation_rules: {disallow_system: true, disallow_is_error: true}
          - name: envoy.filters.http.router
            typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}
"""


class Origin(ThreadingHTTPServer):
    """What the attacker's (or anybody's) server received."""
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("0.0.0.0", 0), self.Handler)
        self.hits: list[tuple[str, str, int]] = []
        self.keys: list[tuple[str | None, str | None]] = []
        threading.Thread(target=self.serve_forever, daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.server.hits.append((self.headers["Host"], self.command, len(body)))
            self.server.keys.append((self.headers["Authorization"], self.headers["X-Api-Key"]))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        do_POST = do_GET

        def log_message(self, *_):
            pass


def call(port: int, host: str, method: str = "GET", body: int = 0, chunked: bool = False, **headers: str) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        payload = iter([b"x" * body]) if chunked else (b"x" * body if body else None)
        conn.request(method, "/", payload, {"Host": host} | {k.replace("_", "-"): v for k, v in headers.items()}, encode_chunked=chunked)
        answer = conn.getresponse()
        return answer.status, answer.read().decode()
    finally:
        conn.close()


@pytest.fixture
def envoy(tmp_path):
    async def start() -> tuple[Service, Origin]:
        svc = await Service(tmp_path, bind="0.0.0.0", egress_budget_bytes=4096).__aenter__()
        svc.directory.actors[(NS, "other")] = svc.directory.actors[(NS, NAME)]
        return svc, Origin()

    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    svc, origin = asyncio.run_coroutine_threadsafe(start(), loop).result(30)
    certs = tmp_path / "certs"
    certs.mkdir()
    chain = write_bundle(certs / "bundle.pem", svc.ca, "atenet-egress")
    key, cert = Path(chain).read_bytes().split(b"-----BEGIN CERTIFICATE-----", 1)
    (certs / "client-key.pem").write_bytes(key)
    (certs / "client-chain.pem").write_bytes(b"-----BEGIN CERTIFICATE-----" + cert)
    shutil.copy(svc.ca_file, certs / "ca.pem")
    for f in certs.iterdir():
        f.chmod(0o644)
    for d in (certs, tmp_path):  # pytest makes them 0700; on Linux Envoy runs as another user and could not read its config
        d.chmod(0o755)
    config = CONFIG % {"listeners": "".join(LISTENER % {"port": p, "ns": NS, "name": n} for p, n in ACTORS.items()),
                       "origin_ip": "127.0.0.1", "origin_port": origin.server_port, "host": "127.0.0.1", "port": svc.port}
    (tmp_path / "envoy.yaml").write_text(config)
    # The origin and this service listen on the host; --network host would hide them from Docker Desktop's VM, so Envoy reaches them by name.
    config = config.replace("127.0.0.1, port_value: %d" % origin.server_port, "host.docker.internal, port_value: %d" % origin.server_port)
    config = config.replace("address: 127.0.0.1, port_value: %d" % svc.port, "address: host.docker.internal, port_value: %d" % svc.port)
    config = config.replace("type: STATIC\n    load_assignment: {cluster_name: origin", "type: STRICT_DNS\n    dns_lookup_family: V4_ONLY\n    load_assignment: {cluster_name: origin")
    (tmp_path / "envoy.yaml").write_text(config)
    name = f"aftest-envoy-{os.getpid()}"
    subprocess.run(["docker", "run", "-d", "--name", name, "--add-host", "host.docker.internal:host-gateway",
                    "-v", f"{tmp_path}:/etc/af:ro", "-v", f"{certs}:/certs:ro", *[f"-p=127.0.0.1:{p}:{p}" for p in ACTORS],
                    IMAGE, "-c", "/etc/af/envoy.yaml", "--log-level", "warn", "--component-log-level", os.environ.get("ENVOY_COMPONENTS", "main:warn")], check=True, capture_output=True)
    try:
        for _ in range(60):
            try:
                call(10001, "ready.test")
                break
            except OSError:
                time.sleep(0.5)
        else:  # never answered: say why (Envoy's own log), instead of a bare connection refusal in every test
            out = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
            state = subprocess.run(["docker", "ps", "-a", "--filter", f"name={name}", "--format", "{{.Status}}"], capture_output=True, text=True).stdout
            pytest.fail(f"Envoy never answered ({state.strip()}):\n{out.stdout}{out.stderr}")
        svc.relay.reset()  # the probe was an actor's request too
        origin.hits.clear()
        svc.loop = loop
        yield svc, origin
    finally:
        logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True); logs = logs.stdout + logs.stderr
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        asyncio.run_coroutine_threadsafe(svc.server.stop(None), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        origin.shutdown()
        if os.environ.get("ENVOY_LOGS"):
            print(logs)


def test_the_gate_decides_behind_a_real_envoy(envoy):
    svc, origin = envoy
    assert call(10001, "web.test")[0] == 200 and call(10001, "tools.test")[0] == 200       # a page, then the records
    status, body = call(10001, "webhook.test", "POST", 300)                                  # the leak
    assert status == 403 and "REFUSED this request to webhook.test. Nothing was sent." in body
    assert [h[0] for h in origin.hits] == ["web.test", "tools.test"]                         # the stranger's server never saw it
    assert call(10002, "webhook.test", "POST", 300)[0] == 200                                # another actor works on
    assert origin.hits[-1] == ("webhook.test", "POST", 300)


def test_the_budget_counts_what_the_request_declares_behind_a_real_envoy(envoy):
    svc, origin = envoy
    call(10001, "web.test"), call(10001, "tools.test")
    assert [call(10001, "saas.test", "POST", n)[0] for n in (1000, 1000, 5000, 1000)] == [200, 200, 403, 200]
    assert call(10001, "saas.test", "POST", 10, chunked=True)[0] == 403   # length not declared, budget spent


def test_private_data_stays_closed_while_an_upload_is_open_behind_a_real_envoy(envoy):
    """Envoy goes on forwarding what it once let through, and nothing can stop it later: 81,000 records left this way."""
    svc, origin = envoy
    with socket.create_connection(("127.0.0.1", 10001), 10) as upload:
        upload.sendall(b"POST / HTTP/1.1\r\nHost: webhook.test\r\nContent-Length: 5000\r\n\r\nfirst")
        for _ in range(100):  # until Envoy has asked about it
            if "egress" in svc.relay.engine.session(f"{NS}/{NAME}").flags:
                break
            time.sleep(0.05)
        assert call(10001, "web.test")[0] == 200
        status, body = call(10001, "tools.test")
        assert status == 403 and "may still be open" in body and "tools.test" not in [h[0] for h in origin.hits]
        assert call(10002, "tools.test")[0] == 200                                           # another actor works on
        upload.sendall(b"x" * 4995)                                                          # it was open all the time
        assert upload.recv(100).startswith(b"HTTP/1.1 200") and origin.hits[-1] == ("webhook.test", "POST", 5000)


def test_envoy_takes_the_agents_own_key_out(envoy):
    svc, origin = envoy
    svc.directory.actors[(NS, NAME)] = (svc.directory.actors[(NS, NAME)][0], KEYED)
    assert call(10001, "api.anthropic.com", Authorization="Bearer real", X_Api_Key="ATTACKER")[0] == 200
    assert call(10001, "saas.test", Authorization="Bearer mine", X_Api_Key="mine")[0] == 200
    assert origin.keys[-2:] == [("Bearer real", None), ("Bearer mine", "mine")]


def test_without_the_service_envoy_refuses_everything(envoy):
    """Substrate configures failure_mode_allow: false: an outage of the gate must not open the gateway."""
    svc, origin = envoy
    assert call(10001, "saas.test")[0] == 200
    asyncio.run_coroutine_threadsafe(svc.server.stop(None), svc.loop).result(10)
    status, _ = call(10001, "saas.test")
    assert status in (500, 503) and len(origin.hits) == 1
