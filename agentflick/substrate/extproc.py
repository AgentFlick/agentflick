"""AgentFlick as an addition to Substrate's own egress gateway: an Envoy ext_proc service (`--experimental-additional-egress-extproc-service`).

    actor ─▶ atunnel ─▶ atenet-egress (Envoy: identity, EgressPolicy, MITM, credentials) ─ headers ─▶ this service ─ allow / 403 ─▶ origin

Substrate keeps every job it has; this service adds the gate. What it can and cannot do follows from what Substrate sends:

- It sees the **headers** of every request Envoy terminated (`https` rules, cleartext `http` rules) and the actor's identity; not
  bodies, not responses, and never a `tls_passthrough` connection. In `strict` an actor whose EgressPolicy has such a rule for a host
  that is not `trusted` therefore gets nothing through this service but its model (see `unseen`). For the rest, the Two-of-Three Rule and the budget work on those requests, with the
  size the request declares (`Content-Length`; a body of unknown length counts as unbounded). The size sensor cannot work: it
  needs the bytes of the connection, which only the gateway replacement (agentflick.substrate.pep) sees.
- Envoy closes the line once it has the answer about a request's headers. So nobody here can cut a request later, or see that it ended: what
  one could still send counts against the session until the actor's process restarts (`late`, Engine.open_requests).
- Substrate runs it after the actor is authenticated and the EgressPolicy applied; a refusal here is an HTTP 403 to the actor.
- Substrate fails closed: if this service is down, requests are refused.

    python -m agentflick.substrate.extproc          (settings from the environment, see deploy/substrate/augment/)
"""

from __future__ import annotations

import asyncio
import itertools
import logging
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import grpc
from envoy.service.ext_proc.v3 import external_processor_pb2 as pb
from envoy.service.ext_proc.v3 import external_processor_pb2_grpc as pb_grpc
from envoy.type.v3 import http_status_pb2

from agentflick.relay.config import load_config, load_zones, write_paths
from agentflick.relay.ctl import serve_ctl
from agentflick.relay.proxy import UNDECLARED, Relay
from agentflick.relay.refusal import explain
from agentflick.relay.sigma_detect import open_event_log
from agentflick.substrate.ateapi_client import AteApiDirectory, _split_bundle
from agentflick.substrate.identity import IdentityError, _actor_from_san
from agentflick.substrate.pep import LIVE_STATES, ActivationTracker, ActorDirectory, clean_source_tags
from agentflick.substrate.policy import agents_keys, host_matches, normalize_hostname

log = logging.getLogger("agentflick.substrate.extproc")

IDENTITY_ATTRIBUTE = "filter_state['dev.ate.actor.identity']"  # what ate-setup asks Envoy to send (request_attributes)
CALLER = "spiffe://cluster.local/ns/ate-system/sa/atenet-egress"  # the only client: Substrate's egress Envoy
# For a request's turn (proxy.REQUESTS_PACE). Envoy waits two seconds for an answer, so one that would have to wait longer is refused instead.
LONGEST_WAIT = 1.5


def refusal(reason: str, text: str, status: int = http_status_pb2.Forbidden) -> pb.ProcessingResponse:
    return pb.ProcessingResponse(immediate_response=pb.ImmediateResponse(
        status=http_status_pb2.HttpStatus(code=status), body=text.encode(),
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


def declared_size(headers: Any, end_of_stream: bool) -> tuple[int, int]:
    """Bytes this request will put on the wire, as far as it says: its headers, and the body it declares, which may come at any time.

    A request that ends with its headers has no body. One with a Content-Length has that much. Anything else (chunked, or a body with
    no length, with any method) has an unknown amount: it counts as unbounded, so a guarded session cannot spend its budget on it.
    So does a WebSocket: what it carries comes after the request, whatever length that declares.
    shortcut: HTTP/2 trailers (up to 60 KB after each body) are neither announced nor seen. The engine reckons with them where the attacker may
    have the server, not at an approved service, which does not show them to anybody; upgrade when Substrate sends them to this service.
    """
    sent = sum(len(h.key) + len(h.raw_value or h.value.encode()) + 4 for h in headers.headers)
    h = header_map(headers)
    if "upgrade" in h or ":protocol" in h or h.get(":method") == "CONNECT":
        return sent, UNDECLARED
    if end_of_stream:
        return sent, 0
    length = h.get("content-length", "")
    if length.isascii() and length.isdigit() and len(length) <= 15 and "transfer-encoding" not in h:
        return sent, max(1, int(length))  # `Content-Length: 0` without the end of the stream: something can still follow
    return sent, UNDECLARED  # whatever the method says: a GET can carry a body too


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
    def __init__(self, relay: Relay, directory: ActorDirectory | None = None, caller: str | None = CALLER,
                 clean_tags: Iterable[str] = ()) -> None:
        self.relay, self.directory, self.caller = relay, directory, caller
        self.activations = ActivationTracker(relay, clean_tags, requests_outlive=True)
        self._reported: set[tuple[str, str]] = set()  # (actor, unseen pattern) already logged in `shield`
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
        try:  # for every request: with a reused answer, what a restarted process read first was wiped with the old one's past
            status = await self.directory.status(atespace, name)
        except Exception as exc:  # no answer: nobody is let through, and the log says why
            log.error("ate-api did not answer for %s: %s", session, type(exc).__name__)
            return "control_plane_error"
        if status is None or status.state not in LIVE_STATES:
            return "actor_not_live"
        self.activations.track(session, status)
        return None

    def unseen(self, rules: list[dict[str, Any]]) -> str | None:
        """A hostname pattern of the actor's `tls_passthrough` rules that can lead to a host which is not `trusted`, or None.

        Substrate forwards those connections without asking this service, so whatever the actor reads through it could leave there.
        shortcut: an actor that uses only such rules never asks here and is not noticed; upgrade when Substrate filters that chain too."""
        for rule in rules:
            for pattern in (rule.get("tls_passthrough") or {}).get("hostnames", ()):
                pattern = pattern.lower()
                known = [h for h in self.relay.zones.hosts if host_matches(pattern, h)]
                if pattern == "*" or any(self.relay.effective_zone(h) != "trusted" for h in [pattern.replace("*", "any"), *known]):
                    return pattern
        return None

    async def decide(self, request: pb.ProcessingRequest) -> pb.ProcessingResponse:
        conn, headers, relay = f"x{next(self._ids)}", header_map(request.request_headers.headers), self.relay
        session = actor_of(request)
        host = host_of(headers.get(":authority") or headers.get("host", ""))
        if not await relay.request_turn(session or "?", host or "?", LONGEST_WAIT):
            return refusal("pace", "AgentFlick: too many requests at once. Try again in a few seconds, with fewer at a time.\n", http_status_pb2.TooManyRequests)
        if session is None or host is None:  # no identity from Envoy, or a name no policy can have allowed
            relay.emit(ev="close", conn=conn, dest=host or "?", decision="cut", reason="actor_identity" if session is None else "bad_host")
            return refusal("identity" if session is None else "host", explain("", host or "?"))
        atespace, name = session.split("/")
        if (why := await self.known_past(session, atespace, name)) is not None:
            relay.emit(ev="close", conn=conn, dest=host, decision="cut", reason=why, agent=session)
            return refusal(why, explain(why, host))
        rules: list[dict[str, Any]] = []
        zone, enforcing = relay.effective_zone(host), relay.mode == "strict" and not relay.audit
        if relay.mode in ("shield", "strict") and self.directory is not None:
            try:
                rules = await self.directory.egress_policy(atespace, name) or []
            except Exception as exc:
                log.error("ate-api did not give the policy of %s: %s", session, type(exc).__name__)
                relay.emit(ev="close", conn=conn, dest=host, decision="cut", reason="control_plane_error", agent=session)
                return refusal("control_plane_error", explain("control_plane_error", host))
            if zone != "trusted" and (pattern := self.unseen(rules)) is not None:
                if (session, pattern) not in self._reported:
                    self._reported.add((session, pattern))
                    log.warning("%s has a tls_passthrough rule for %s, which AgentFlick cannot watch: make it an https rule", session, pattern)
                    if relay.mode == "shield" or relay.audit:
                        relay.emit(ev="would_block", conn=conn, dest=host, zone=zone, mode=relay.mode, reason="unseen_path", agent=session)
                if enforcing:
                    relay.stats.blocked.append(host)
                    relay.emit(ev="close", conn=conn, dest=host, zone=zone, mode=relay.mode, decision="cut", reason="unseen_path", agent=session)
                    return refusal("unseen_path", explain("unseen_path", host))
        if text := relay.refuse_write(session, host, (headers.get(":method", ""), headers.get(":path", ""), headers), conn_id=conn):
            return refusal("write_path", text)
        web = [rule.get("http") or rule.get("https") or {} for rule in rules]
        here = [r for r in web if any(host_matches(p, host) for p in r.get("hostnames", ()))]  # whichever port: this service is not told
        dropped, in_address = agents_keys(here, headers, headers.get(":path", "")) if enforcing else ([], False)
        if in_address:
            log.info("%s: a key in the address of a request to %s, where a rule sets the key: refused", session, host)
            relay.stats.blocked.append(host)
            relay.emit(ev="close", conn=conn, dest=host, zone=zone, mode=relay.mode, decision="cut", reason="other_key", agent=session)
            return refusal("other_key", explain("other_key", host))
        sent, late = declared_size(request.request_headers.headers, request.request_headers.end_of_stream)
        if reason := relay.judge(session, host, sent + late, agent=session, conn_id=conn, late=late):
            return refusal(reason, relay.explain(session, host, zone, reason))
        return pb.ProcessingResponse(request_headers=pb.HeadersResponse(response=pb.CommonResponse(
            header_mutation=pb.HeaderMutation(remove_headers=dropped))))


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
    relay.write_paths = write_paths(env.get("WRITE_PATHS", ""))
    directory = AteApiDirectory(env.get("ATEAPI_ADDRESS", "dns:///api.ate-system.svc:443"), env["ATEAPI_CA_FILE"], env["ATEAPI_CLIENT_BUNDLE"])
    server = grpc.aio.server()
    pb_grpc.add_ExternalProcessorServicer_to_server(ExtProcGate(relay, directory, env.get("CALLER_SPIFFE_ID", CALLER), clean_source_tags(env)), server)
    port = server.add_secure_port(f"[::]:{env.get('EXTPROC_PORT', '50051')}", credentials(env["SERVING_BUNDLE"], env["CALLER_CA_FILE"]))
    await server.start()
    log.info("ext_proc listening on :%d, relay mode %s (gate only: no size sensor in this mode)", port, relay.mode)
    ctl = await serve_ctl(relay, cfg.ctl_socket)
    async with ctl:
        await asyncio.gather(server.wait_for_termination(), ctl.serve_forever())


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    asyncio.run(main())
