"""AgentFlick as an addition to Substrate's own egress gateway: an Envoy ext_proc service (`--experimental-additional-egress-extproc-service`).

    actor ─▶ atunnel ─▶ atenet-egress (Envoy: identity, EgressPolicy, MITM, credentials) ─ headers ─▶ this service ─ allow / 403 ─▶ origin

Substrate keeps every job it has; this service adds the gate. What it can and cannot do follows from what Substrate sends:

- It sees the **headers** of every request Envoy terminated (`https` rules, cleartext `http` rules) and the actor's identity; not
  bodies, not responses, and never a `tls_passthrough` connection. So the Two-of-Three Rule and the budget work on those requests, with the
  size the request declares (`Content-Length`; a body of unknown length counts as unbounded). The size sensor cannot work: it
  needs the bytes of the connection, which only the gateway replacement (agentflick.substrate.pep) sees.
- Substrate runs it after the actor is authenticated and the EgressPolicy applied; a refusal here is an HTTP 403 to the actor.
- Substrate fails closed: if this service is down, requests are refused.

    python -m agentflick.substrate.extproc          (settings from the environment, see deploy/substrate/augment/)
"""

from __future__ import annotations

import asyncio
import itertools
import logging
import os
import time
from pathlib import Path
from typing import Any

import grpc
from envoy.service.ext_proc.v3 import external_processor_pb2 as pb
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pb_grpc
from envoy.type.v3 import http_status_pb2

from agentflick.relay.config import load_config, load_zones
from agentflick.relay.ctl import serve_ctl
from agentflick.relay.proxy import Relay
from agentflick.relay.sigma_detect import open_event_log
from agentflick.substrate.ateapi_client import AteApiDirectory, _split_bundle
from agentflick.substrate.identity import IdentityError, _actor_from_san
from agentflick.substrate.pep import LIVE_STATES, ActivationTracker, ActorDirectory, ActorStatus
from agentflick.substrate.policy import normalize_hostname

log = logging.getLogger("agentflick.substrate.extproc")

IDENTITY_ATTRIBUTE = "filter_state['dev.ate.actor.identity']"  # what ate-setup asks Envoy to send (request_attributes)
CALLER = "spiffe://cluster.local/ns/ate-system/sa/atenet-egress"  # the only client: Substrate's egress Envoy
STATUS_TTL = 5.0  # seconds an actor's status from ate-api is reused (like the gateway's policy cache)
UNBOUNDED = 1 << 40  # cost of a body whose length is not declared: no budget covers it
BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})


def refusal(reason: str) -> pb.ProcessingResponse:
    return pb.ProcessingResponse(immediate_response=pb.ImmediateResponse(
        status=http_status_pb2.HttpStatus(code=http_status_pb2.Forbidden), body=f"AgentFlick: request refused ({reason})\n".encode(),
        details=f"agentflick_{reason}"))


def header_map(headers: Any) -> dict[str, str]:
    """Lower-case name -> value of the request headers; the first of a repeated one (Substrate's policy has already seen the request)."""
    out: dict[str, str] = {}
    for h in headers.headers:
        out.setdefault(h.key.lower(), (h.raw_value or h.value.encode()).decode("latin-1"))
    return out


def host_of(authority: str) -> str | None:
    """The name in `host[:port]`; None for anything that is not a DNS name (an IP address is never in an EgressPolicy)."""
    name, colon, port = authority.rpartition(":")
    return normalize_hostname(name if colon and port.isdigit() else authority)


def declared_cost(headers: Any, end_of_stream: bool) -> int:
    """Bytes this request will put on the wire, as far as it says: its headers, plus the body it declares.

    A request that ends with its headers has no body. One with a Content-Length has that much. Anything else that can carry a body
    (chunked, or no length at all) has an unknown amount: it counts as unbounded, so a guarded session cannot spend its budget on it.
    """
    sent = sum(len(h.key) + len(h.raw_value or h.value.encode()) + 4 for h in headers.headers)
    if end_of_stream:
        return sent
    h = header_map(headers)
    length = h.get("content-length", "")
    if length.isascii() and length.isdigit() and len(length) <= 15 and "transfer-encoding" not in h:
        return sent + int(length)
    return UNBOUNDED if h.get(":method", "POST").upper() in BODY_METHODS or "transfer-encoding" in h else sent


def actor_of(request: pb.ProcessingRequest) -> str | None:
    """"atespace/name" from the identity Envoy asserts (the actor's certificate, never a header the actor wrote)."""
    for struct in request.attributes.values():
        field = struct.fields.get(IDENTITY_ATTRIBUTE)
        if field is not None and field.string_value:
            try:
                return "/".join(_actor_from_san(field.string_value))
            except IdentityError:
                return None
    return None


class ExtProcGate(pb_grpc.ExternalProcessorServicer):
    def __init__(self, relay: Relay, directory: ActorDirectory | None = None, caller: str | None = CALLER) -> None:
        self.relay, self.directory, self.caller = relay, directory, caller
        self.activations = ActivationTracker(relay)
        self._status: dict[str, tuple[float, ActorStatus | None]] = {}
        self._ids = itertools.count(1)

    async def Process(self, request_iterator, context):  # noqa: N802 (the generated name)
        if self.caller and self.caller.encode() not in (context.auth_context().get("x509_subject_alternative_name") or []):
            await context.abort(grpc.StatusCode.PERMISSION_DENIED, "not the egress gateway")
        async for request in request_iterator:
            kind = request.WhichOneof("request")
            if kind == "request_headers":
                yield await self.decide(request)
            elif kind:  # Substrate asks only for request headers; anything else is let through unchanged
                yield pb.ProcessingResponse(**{kind: getattr(pb, "BodyResponse" if "body" in kind else
                                                              "TrailersResponse" if "trailers" in kind else "HeadersResponse")()})

    async def known_past(self, session: str, atespace: str, name: str) -> str | None:
        """Tells the activation tracker what ate-api says about this actor; a reason to refuse if that cannot be known."""
        if self.directory is None:
            return None
        cached = self._status.get(session)
        if cached is None or time.monotonic() - cached[0] > STATUS_TTL:
            try:
                cached = self._status[session] = (time.monotonic(), await self.directory.status(atespace, name))
            except Exception as exc:  # no answer: nobody is let through, and the log says why
                log.error("ate-api did not answer for %s: %s", session, type(exc).__name__)
                return "control_plane_error"
        status = cached[1]
        if status is None or status.state not in LIVE_STATES:
            return "actor_not_live"
        self.activations.track(session, status)
        return None

    async def decide(self, request: pb.ProcessingRequest) -> pb.ProcessingResponse:
        conn, headers, relay = f"x{next(self._ids)}", header_map(request.request_headers.headers), self.relay
        session = actor_of(request)
        host = host_of(headers.get(":authority") or headers.get("host", ""))
        if session is None or host is None:  # no identity from Envoy, or a name no policy can have allowed
            relay.emit(ev="close", conn=conn, dest=host or "?", decision="cut", reason="actor_identity" if session is None else "bad_host")
            return refusal("identity" if session is None else "host")
        atespace, name = session.split("/")
        if (why := await self.known_past(session, atespace, name)) is not None:
            relay.emit(ev="close", conn=conn, dest=host, decision="cut", reason=why, agent=session)
            return refusal(why)
        cost = declared_cost(request.request_headers.headers, request.request_headers.end_of_stream)
        reason = relay.judge(session, host, cost, agent=session, conn_id=conn)
        return refusal(reason) if reason else pb.ProcessingResponse(request_headers=pb.HeadersResponse())


def credentials(bundle: str, client_ca: str):
    """mTLS server credentials that follow the rotated certificate files (the pod certificate is short-lived)."""
    def config() -> grpc.ServerCertificateConfiguration:
        key, chain = _split_bundle(Path(bundle).read_bytes())
        return grpc.ssl_server_certificate_configuration([(key, chain)], root_certificates=Path(client_ca).read_bytes())

    seen = [os.stat(bundle).st_mtime, os.stat(client_ca).st_mtime]

    def fetch() -> grpc.ServerCertificateConfiguration | None:
        now = [os.stat(bundle).st_mtime, os.stat(client_ca).st_mtime]
        if now == seen:
            return None
        seen[:] = now
        log.info("serving certificate reloaded")
        return config()
    return grpc.dynamic_ssl_server_credentials(config(), fetch, require_client_authentication=True)


async def main() -> None:
    env = os.environ
    cfg = load_config()
    relay = Relay(cfg, load_zones(), open_event_log(cfg))
    directory = AteApiDirectory(env.get("ATEAPI_ADDRESS", "dns:///api.ate-system.svc:443"), env["ATEAPI_CA_FILE"], env["ATEAPI_CLIENT_BUNDLE"])
    server = grpc.aio.server()
    pb_grpc.add_ExternalProcessorServicer_to_server(ExtProcGate(relay, directory, env.get("CALLER_SPIFFE_ID", CALLER)), server)
    port = server.add_secure_port(f"[::]:{env.get('EXTPROC_PORT', '50051')}", credentials(env["SERVING_BUNDLE"], env["CALLER_CA_FILE"]))
    await server.start()
    log.info("ext_proc listening on :%d, relay mode %s (gate only: no size sensor in this mode)", port, relay.mode)
    ctl = await serve_ctl(relay, cfg.ctl_socket)
    async with ctl:
        await asyncio.gather(server.wait_for_termination(), ctl.serve_forever())


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    asyncio.run(main())
