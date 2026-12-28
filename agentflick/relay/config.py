"""Loads and validates the relay configuration (config.yaml) and the target zones (zones.yaml)."""

from __future__ import annotations

import hashlib
import math
import os
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, unquote, urlsplit

import yaml

from agentflick.inference.params import (FINISHED_MAX_BYTES, GATE_FLAGS, HANDSHAKE_BUDGET_BYTES, RISK_COMPONENTS, FlowParams,
                              GateParams, RiskParams)
from agentflick.relay.addr import canonical, is_ip

Zone = Literal["untrusted_content", "sensitive_source", "external_sink", "allowed", "trusted", "agent",
               "sensitive_write", "shared_store", "shared_saas", "canary", "model", "read_only"]
# `trusted`: addresses counted neither as a sensitive source nor as an upload target: no limit applies. For the agent's own infrastructure,
# such as a log collector; a model provider only if the agent cannot choose the API key (docs/install.md).
ZONES: tuple[Zone, ...] = ("untrusted_content", "sensitive_source", "external_sink", "allowed", "trusted", "agent",
                           "sensitive_write", "shared_store", "shared_saas", "canary", "model", "read_only")
NO_FLAG_ZONES = frozenset({"trusted", "canary", "model"})  # `canary` is never connected to: the relay refuses it and quarantines the session
OWN_ZONES = frozenset({"trusted", "model"})  # what the agent cannot work without: open to a quarantined session too
# These hold only if somebody looks at every request (Substrate's `https` rules): `model` takes questions to the model and no key but the
# gateway's, `read_only` takes reads that the gateway writes itself. Any other front end refuses such a host.
REQUEST_ZONES = frozenset({"model", "read_only"})
# Where strangers may own the host: closed to a session with outside content and private data, whatever its budget. An address in a text counts the same.
STRANGERS = frozenset({"untrusted_content", "external_sink", "canary"})
MODES = ("off", "allowlist", "shield", "strict")
WILDCARD_HOSTS = frozenset({"0.0.0.0", "::", "*"})  # all interfaces
# Zones used for servers in the outside world. A name in these zones resolving to an internal network address
# (a name whose DNS is in someone else's hands pointing at an internal server) is refused in a real deployment.
OUTSIDE_ZONES = frozenset({"untrusted_content", "external_sink", "allowed", "shared_saas", "read_only"})
# What to do with a client that presents no identity: the old behaviour (session = source IP) or refusal with 407.
AUTH_POLICIES = ("session_by_ip", "reject")

HERE = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = HERE / "config.yaml"
DEFAULT_ZONES_PATH = HERE / "zones.yaml"


class ConfigError(ValueError):
    """The configuration file is missing or inconsistent."""


@dataclass(frozen=True, slots=True)
class HoldConfig:
    quiet_ms: float
    max_ms: float


@dataclass(frozen=True, slots=True)
class AddressCheckConfig:
    """Address check (agentflick/relay/addr.py): alias and internal-address rules."""

    enabled: bool
    deny_private_unlisted: bool   # a name or IP not in the lists cannot go to an internal network address
    deny_private_outside: bool    # a name in an outside-world zone (OUTSIDE_ZONES) cannot resolve to an internal network address
    refresh_seconds: float
    deny_shared_zones: bool = True  # a connection whose address is shared with a configured name in another zone is not opened


@dataclass(frozen=True, slots=True)
class AgentIdentity:
    name: str
    token_sha256: bytes | None  # SHA-256 digest of the key; None means no key is set (agent passive)
    hosts: frozenset[str]       # names of this agent reached through the relay (hosts in the `agent` zone)


@dataclass(frozen=True, slots=True)
class AuthConfig:
    unauthenticated: str                # AUTH_POLICIES
    agents: Mapping[str, AgentIdentity]
    hosts: Mapping[str, str]            # host -> agent name (union of agents[*].hosts)

    @property
    def active(self) -> bool:
        """Whether at least one agent has a key set (identity in use)."""
        return any(a.token_sha256 is not None for a in self.agents.values())

    def agent_of_host(self, host: str) -> str | None:
        """Name of the ACTIVE agent the host is bound to. Subdomains map to their parent (same rule as zone_of)."""
        name = normalize_host(host)
        while name:
            agent = self.hosts.get(name)
            if agent is not None:
                return agent if self.agents[agent].token_sha256 is not None else None
            _, _, name = name.partition(".")
        return None


@dataclass(frozen=True, slots=True)
class AnomalyConfig:
    """Per-session rate limits that only WARN (an `anomaly` event). 0 = that check is off."""

    window_seconds: float = 60.0
    max_connections: int = 0   # CONNECTs per window (runaway loop, scanning)
    max_refusals: int = 0      # refused connections per window (an agent that looks for a way around)
    max_new_hosts: int = 0     # distinct hosts first contacted per window (recon, many-destination exfiltration)
    max_bytes: int = 0         # bytes forwarded to the target per window (all zones, the model provider included)


NO_AUTH = AuthConfig(unauthenticated="session_by_ip", agents={}, hosts={})  # identity off: session = source IP


@dataclass(frozen=True, slots=True)
class RelayConfig:
    listen_hosts: tuple[str, ...]  # addresses to listen on; should be only the interfaces facing the agent networks
    listen_port: int
    mode: str
    baseline_allowlist: frozenset[str]
    connect_timeout_seconds: float
    events_path: str
    ctl_socket: str
    zones_state: str | None  # file where zone changes made from administration are saved
    flow: FlowParams
    risk: RiskParams
    gate: GateParams
    hold: HoldConfig
    address_check: AddressCheckConfig

    @property
    def listen_host(self) -> str:
        return self.listen_hosts[0]
    auth: AuthConfig
    anomaly: AnomalyConfig = AnomalyConfig()
    sessions_state: str | None = None  # file the sessions are kept in across a restart; None: a restart forgets every flag
    sigma_dir: str | None = None  # directory of Sigma rules matched against the event stream (optional: needs pysigma)
    events_max_bytes: int = 1_000_000_000  # past this the event log becomes `<events_path>.1`, replacing the one before; 0: it grows


@dataclass(frozen=True, slots=True)
class Zones:
    hosts: dict[str, Zone]
    default: Zone

    def match(self, host: str) -> str | None:
        """Returns the list entry the host matches (itself or a parent domain); None if not in the list."""
        name = normalize_host(host)
        while name:
            if name in self.hosts:
                return name
            _, _, name = name.partition(".")
        return None

    def zone_of(self, host: str) -> Zone:
        """Returns the host's zone. Subdomains map to their parent domain."""
        entry = self.match(host)
        return self.default if entry is None else self.hosts[entry]

    def with_host(self, host: str, zone: Zone | None) -> Zones:
        """Returns a new copy with the host moved to the given zone (removed from the list if zone=None)."""
        name = zone_name(host)
        hosts = dict(self.hosts)
        if zone is None:
            if name not in hosts:
                raise ConfigError(f"{name} is not in the zone lists.")
            del hosts[name]
        else:
            if zone not in ZONES:
                raise ConfigError(f"invalid zone: {zone}")
            hosts[name] = zone
        return Zones(hosts=hosts, default=self.default)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {z: sorted(h for h, hz in self.hosts.items() if hz == z) for z in ZONES}
        data["default"] = self.default
        return data

    def nothing_sensitive(self, gate: GateParams) -> bool:
        """True: no zone in use raises `sensitive`, so no session can collect all three flags and no read is remembered: neither the
        gate nor the sensor will ever stop a leak. The production template starts out like this."""
        used = {*self.hosts.values(), self.default}
        return "sensitive" not in gate.initial.union(*(gate.flags.get(z, frozenset()) for z in used))


NOTHING_SENSITIVE = ("NOT PROTECTING: no host is listed as holding private data, so neither `shield` nor `strict` can stop a leak. "
                     "List your CRM, file server, database or private repositories under `sensitive_source`")


_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*")


# A DNS name as clients send it: ASCII, labels of 1-63 characters. Underscores occur in Compose service names.
_TARGET_RE = re.compile(r"[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})*")


def normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def target_name(raw: str) -> str | None:
    """A host as a CONNECT line can name it, in the form it is compared in; None if it is no IP address and no possible DNS name. The scope of an
    address (`fe80::1%eth0`) means something only on the machine that wrote it, and it can be of any length."""
    name = normalize_host(raw)
    if "%" not in name and is_ip(name):
        return canonical(name)
    return name if len(name) <= 253 and _TARGET_RE.fullmatch(name) else None


def _host_list(raw: Any, where: str) -> list[str]:
    """The names of one list. An entry that can never match looks like protection and gives none, so it is an error."""
    if raw is not None and not isinstance(raw, (list, dict)):  # a string would be read letter by letter
        raise ConfigError(f"{where} must be a list")
    names = []
    for item in raw or []:
        name = target_name(item) if isinstance(item, str) else None
        if name is None:
            raise ConfigError(f"{where}: {item!r} can never match. Write a host name or an IP address, such as crm.company.example "
                              "(subdomains are included): no wildcard, no https://, no port")
        names.append(name)
    return names


def zone_name(host: str) -> str:
    """The name of a host whose zone an administrator changes: what the zone list takes, in its form."""
    return _host_list([host], "zone")[0]


def one_spelling(target: str) -> str:
    """The same request target in the spelling that everybody gets, or each letter of it could be a bit: as browsers write it (the percent-encode
    sets of url.spec.whatwg.org), and `%63` as `c` (RFC 3986, 6.2.2)."""
    def plain(m: re.Match[str]) -> str:
        return c if re.fullmatch(r"[\w.~-]", c := chr(int(m[1], 16)), re.ASCII) else m[0].upper()

    def encoded(m: re.Match[str]) -> str:
        return quote(m[0], safe="")
    path, mark, query = re.sub(r"%([0-9A-Fa-f]{2})", plain, target).partition("?")
    return re.sub(r'[^!-~]|["<>^`{}]', encoded, path) + mark + re.sub(r"""[^!-~]|["<>']""", encoded, query)


def parse_page(url: str, typed: bool = True) -> tuple[str, int, str]:
    """(host, port, request target) of one page. What the owner typed has to be plain, and a `*` in it was meant as a wildcard. An address that a
    web search returned (not `typed`) can hold anything."""
    parts = urlsplit(url)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None or "#" in url or re.search(r"[\x00-\x1f\x7f]", url)
            or typed and ("*" in url or not re.fullmatch(r"[\x21-\x7e]+", url))):
        raise ConfigError(f"fixed page {url!r}: write one whole https address, without user, fragment or wildcard")
    host = parts.hostname
    try:
        if not host.isascii() and (name := host.encode("idna")).decode("idna") == host:  # not where Python and browsers read a name differently
            host = name.decode()
        return validate_host(host), parts.port or 443, one_spelling(target)
    except ValueError as exc:  # a port that is none
        raise ConfigError(f"fixed page {url!r}: {exc}") from exc


_SMART_HTTP_READ = re.compile(r"(?:/[^/]+){2,}/git-upload-pack")  # fetch and clone are a POST that only reads
METHOD_OVERRIDE = ("x-http-method-override", "x-http-method", "x-method-override")


def write_paths(urls: str) -> dict[str, tuple[str, ...]]:
    """host -> the paths that may be written to there, from whole https addresses separated by spaces."""
    out: dict[str, tuple[str, ...]] = {}
    for url in urls.split():
        host, port, target = parse_page(url)
        path = urlsplit(url).path or "/"  # as it was typed
        if "?" in target or port != 443:
            raise ConfigError(f"write path {url!r}: no query and no port")
        out[host] = (*out.get(host, ()), path.rstrip("/"))
    return out


def readings(path: str) -> list[str] | None:
    """The path as sent and after each round of decoding. None: still not plain after five, which no honest client sends and which would
    keep the relay busy for seconds."""
    forms = [path]
    while (path := unquote(path)) != forms[-1]:
        if len(forms) > 5:
            return None
        forms.append(path)
    return forms


def as_variables(headers: Mapping[str, str]) -> dict[str, str]:
    """Headers as the frameworks see them that get each one as a variable (CGI, WSGI): `_` and `-` are the same there. Two with one name count with both values."""
    out: dict[str, str] = {}
    for name, value in headers.items():
        name = name.replace("_", "-")
        out[name] = f"{out[name]}, {value}" if name in out else value
    return out


def may_write(paths: tuple[str, ...], method: str, target: str, headers: Mapping[str, str]) -> bool:
    """Whether this request only reads, or writes at or below one of `paths`. Header names in lower case."""
    (path, _, query), headers = target.partition("?"), as_variables(headers)
    if method in ("GET", "HEAD", "OPTIONS") and "git-receive-pack" not in unquote(query) and not any(h in headers for h in METHOD_OVERRIDE):
        return True
    if (forms := readings(path)) is None:
        return False
    plain = forms[-1]
    parts = plain.split("/")[1:]
    if "\\" in plain or "" in parts[:-1] or any(p == "." or p.startswith("..") for p in parts):
        return False  # the server may read another path out of it than we do
    if (method == "POST" and _SMART_HTTP_READ.fullmatch(plain) and "api" not in parts
            and headers.get("content-type") == "application/x-git-upload-pack-request"):
        return True
    return any(path == p or path.startswith(p + "/") for p in paths)


def validate_host(host: str) -> str:
    """Normalises a host name coming from administration; raises if it is not a valid DNS name."""
    name = normalize_host(str(host))
    if not name or len(name) > 253 or not _HOST_RE.fullmatch(name):
        raise ConfigError(f"Invalid address: \"{host}\". Example: crm.company.example")
    return name


class _Once(yaml.SafeLoader):
    """Of two parts with one name YAML takes the last, without a word: a second `sensitive_source:` would leave the hosts of the first one unprotected."""

    def compose_mapping_node(self, anchor: str | None) -> yaml.MappingNode:  # before `<<` puts the names of another part into this one
        node, seen = super().compose_mapping_node(anchor), set()
        for key in (key for key, _ in node.value if isinstance(key, yaml.ScalarNode)):
            if key.value in seen:
                raise yaml.constructor.ConstructorError(None, None, f"`{key.value}` is there twice", key.start_mark)
            seen.add(key.value)
        return node


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), _Once)
    except FileNotFoundError as exc:
        raise ConfigError(f"file not found: {path}") from exc
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: the root element must be a mapping")
    return data


def _require(section: Any, key: str, where: str) -> Any:
    if not isinstance(section, dict) or key not in section:
        raise ConfigError(f"{where}.{key} missing")
    return section[key]


def _known(section: dict[str, Any], keys: set[str], where: str) -> None:
    """A misspelt key would be ignored and the protection it sets would silently stay at its default."""
    if unknown := set(section) - keys:
        raise ConfigError(f"{where}: unknown keys {sorted(map(str, unknown))}")


def _parse_flow(raw: dict[str, Any]) -> FlowParams:
    def num(key: str) -> float:
        return float(_require(raw, key, "flow"))

    _known(raw, set(FlowParams.__slots__), "flow")

    flow = FlowParams(
        window_seconds=num("window_seconds"),
        ratio_min=num("ratio_min"),
        ratio_max=num("ratio_max"),
        expected_ratio=num("expected_ratio"),
        fetch_min_bytes=int(num("fetch_min_bytes")),
        read_min_bytes=int(num("read_min_bytes")),
        upload_min_bytes=int(num("upload_min_bytes")),
        session_ttl_seconds=num("session_ttl_seconds"),
        finished_max_bytes=int(raw.get("finished_max_bytes", FINISHED_MAX_BYTES)),
        handshake_budget_bytes=int(raw.get("handshake_budget_bytes", HANDSHAKE_BUDGET_BYTES)),
    )
    if flow.window_seconds <= 0 or flow.session_ttl_seconds <= 0:
        raise ConfigError("flow: window_seconds and session_ttl_seconds must be positive")
    if not 0 < flow.ratio_min < flow.ratio_max:
        raise ConfigError("flow: must satisfy 0 < ratio_min < ratio_max")
    if not flow.ratio_min < flow.expected_ratio < flow.ratio_max:
        raise ConfigError("flow.expected_ratio must be inside the similarity band")
    if min(flow.fetch_min_bytes, flow.read_min_bytes, flow.upload_min_bytes,
           flow.finished_max_bytes, flow.handshake_budget_bytes) < 0:
        raise ConfigError("flow: byte thresholds cannot be negative")
    return flow


def _parse_risk(raw: dict[str, Any]) -> RiskParams:
    weights_raw = _require(raw, "weights", "risk")
    _known(raw, set(RiskParams.__slots__), "risk")
    missing = set(RISK_COMPONENTS) - set(weights_raw)
    unknown = set(weights_raw) - set(RISK_COMPONENTS)
    if missing or unknown:
        raise ConfigError(f"risk.weights: missing={sorted(missing)} unknown={sorted(unknown)}")
    weights = {k: float(v) for k, v in weights_raw.items()}
    if any(w < 0 for w in weights.values()):
        raise ConfigError("risk.weights cannot be negative")
    if not math.isclose(sum(weights.values()), 1.0, abs_tol=1e-6):
        raise ConfigError(f"risk.weights must sum to 1 (currently {sum(weights.values()):.3f})")

    sinks_raw = _require(raw, "sink_scores", "risk")
    sinks = {str(k): float(v) for k, v in sinks_raw.items()}
    if "allowed" in sinks:  # a configuration older than this zone: without a score the sensor would not see uploads to it
        sinks.setdefault("shared_saas", sinks["allowed"])
    if bad := set(sinks) - set(ZONES):
        raise ConfigError(f"risk.sink_scores: unknown zones {sorted(bad)}")
    if "sensitive_source" in sinks:
        raise ConfigError("risk.sink_scores: sensitive_source cannot be an upload target")
    if own := OWN_ZONES & set(sinks):  # this is exactly what these zones mean: data sent there is not counted
        raise ConfigError(f"risk.sink_scores: {min(own)} cannot be an upload target")
    if any(not 0 <= v <= 1 for v in sinks.values()):
        raise ConfigError("risk.sink_scores must be between 0 and 1")

    risk = RiskParams(
        weights=weights,
        sink_scores=sinks,
        warn_at=float(_require(raw, "warn_at", "risk")),
        cut_at=float(_require(raw, "cut_at", "risk")),
    )
    if not 0 < risk.warn_at < risk.cut_at <= 1:
        raise ConfigError("risk: must satisfy 0 < warn_at < cut_at <= 1")
    return risk


def _parse_gate(raw: dict[str, Any]) -> GateParams:
    # These came later: a configuration without them keeps loading, with the zone's strict meaning.
    flags_raw = {"shared_saas": ["untrusted", "egress"], "read_only": ["untrusted"]} | dict(_require(raw, "flags", "gate"))
    _known(raw, set(GateParams.__slots__), "gate")
    if bad := set(flags_raw) - set(ZONES):
        raise ConfigError(f"gate.flags: unknown zones {sorted(bad)}")
    if missing := set(ZONES) - NO_FLAG_ZONES - set(flags_raw):  # a zone with no entry would raise no flag: the gate would be open
        raise ConfigError(f"gate.flags: missing zones {sorted(missing)} (write [] for a zone that raises no flag)")
    flags = {zone: frozenset(str(f) for f in names or []) for zone, names in flags_raw.items()}
    if bad := set().union(*flags.values()) - set(GATE_FLAGS):
        raise ConfigError(f"gate.flags: unknown flags {sorted(bad)} (options: {', '.join(GATE_FLAGS)})")
    initial = frozenset(str(f) for f in _require(raw, "initial", "gate") or [])
    if unknown := initial - set(GATE_FLAGS):
        raise ConfigError(f"gate.initial: unknown flags {sorted(unknown)}")
    if len(initial) == len(GATE_FLAGS):
        raise ConfigError("gate.initial: all three flags cannot be given at once")
    budget = raw.get("egress_budget_bytes", 0)
    if env := os.environ.get("RELAY_GATE_EGRESS_BUDGET"):  # for measurement scripts, like RELAY_MODE
        budget = int(env) if env.isdigit() else env
    if not isinstance(budget, int) or isinstance(budget, bool) or budget < 0:
        raise ConfigError("gate.egress_budget_bytes: must be 0 or a positive integer")
    connection = raw.get("connection_cost_bytes", 64)
    if not isinstance(connection, int) or isinstance(connection, bool) or connection < 0:
        raise ConfigError("gate.connection_cost_bytes: must be 0 or a positive integer")
    openings = raw.get("opening_budget_bytes", 16384)
    if not isinstance(openings, int) or isinstance(openings, bool) or openings < 0:
        raise ConfigError("gate.opening_budget_bytes: must be 0 or a positive integer")
    life = raw.get("session_budget_bytes", 0)
    if not isinstance(life, int) or isinstance(life, bool) or life < 0:
        raise ConfigError("gate.session_budget_bytes: must be 0 or a positive integer")
    if life and budget and life < budget:
        raise ConfigError("gate.session_budget_bytes: must not be smaller than gate.egress_budget_bytes")
    fetch = raw.get("clean_fetch_bytes")
    if env := os.environ.get("RELAY_GATE_CLEAN_FETCH"):
        fetch = int(env) if env.isdigit() else env
    if fetch is not None and (not isinstance(fetch, int) or isinstance(fetch, bool) or fetch < 0):
        raise ConfigError("gate.clean_fetch_bytes: must be 0 or a positive integer")
    if fetch and budget and fetch > budget:
        raise ConfigError("gate.clean_fetch_bytes: must not be larger than gate.egress_budget_bytes")
    dest, dest_seconds, dest_enforce = raw.get("dest_budget_bytes", 0), raw.get("dest_budget_seconds", 86400), raw.get("dest_budget_enforce", False)
    if not isinstance(dest, int) or isinstance(dest, bool) or dest < 0:
        raise ConfigError("gate.dest_budget_bytes: must be 0 or a positive integer")
    if dest and dest < budget:
        raise ConfigError("gate.dest_budget_bytes: must not be smaller than gate.egress_budget_bytes")
    if not isinstance(dest_seconds, (int, float)) or isinstance(dest_seconds, bool) or not 0 < dest_seconds < float("inf"):
        raise ConfigError("gate.dest_budget_seconds: must be a positive number")
    if not isinstance(dest_enforce, bool):
        raise ConfigError("gate.dest_budget_enforce: must be true or false")
    sources = raw.get("source_budget_bytes", 0)
    if env := os.environ.get("RELAY_GATE_SOURCE_BUDGET"):
        sources = int(env) if env.isdigit() else env
    if not isinstance(sources, int) or isinstance(sources, bool) or sources < 0:
        raise ConfigError("gate.source_budget_bytes: must be 0 or a positive integer")
    audit = raw.get("audit", False)
    if env := os.environ.get("RELAY_GATE_AUDIT"):
        if (audit := {"1": True, "true": True, "on": True, "0": False, "false": False, "off": False}.get(env.lower())) is None:
            raise ConfigError("RELAY_GATE_AUDIT must be true or false")
    ttl = raw.get("approval_ttl_seconds", 300)
    cap = raw.get("max_pending_per_session", 20)
    quarantine = raw.get("quarantine_after_cuts", 0)
    if not isinstance(audit, bool):
        raise ConfigError("gate.audit: must be true or false")
    if not isinstance(ttl, (int, float)) or isinstance(ttl, bool) or ttl <= 0:
        raise ConfigError("gate.approval_ttl_seconds: must be a positive number")
    for name, value in (("max_pending_per_session", cap), ("quarantine_after_cuts", quarantine)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ConfigError(f"gate.{name}: must be 0 or a positive integer")
    if cap == 0:
        raise ConfigError("gate.max_pending_per_session: must be a positive integer")
    return GateParams(flags=flags, initial=initial, egress_budget_bytes=budget, connection_cost_bytes=connection, opening_budget_bytes=openings,
                      session_budget_bytes=life, clean_fetch_bytes=fetch, audit=audit,
                      dest_budget_bytes=dest, dest_budget_seconds=float(dest_seconds), dest_budget_enforce=dest_enforce, source_budget_bytes=sources,
                      approval_ttl_seconds=float(ttl), max_pending_per_session=cap, quarantine_after_cuts=quarantine)


def _parse_listen_hosts(raw: Any) -> tuple[str, ...]:
    """`listen.host`: a single name or a list. RELAY_LISTEN_HOSTS (comma-separated) overrides it."""
    env = os.environ.get("RELAY_LISTEN_HOSTS")
    if env:
        items: list[Any] = env.split(",")
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    else:
        items = [raw]
    hosts = tuple(dict.fromkeys(str(item).strip() for item in items if str(item).strip()))
    if not hosts or any(item is None for item in items):
        raise ConfigError("listen.host cannot be empty")
    if len(hosts) > 1 and WILDCARD_HOSTS & set(hosts):
        raise ConfigError("listen.host: all interfaces (0.0.0.0) cannot be combined with other addresses")
    return hosts


def _parse_address_check(raw: Any) -> AddressCheckConfig:
    """If the section is missing the check is on: an old configuration file must not silently switch protection off."""
    raw = {} if raw is None else raw
    if not isinstance(raw, dict):
        raise ConfigError("address_check must be a mapping")
    flags = ("enabled", "deny_private_unlisted", "deny_private_outside", "deny_shared_zones")
    if unknown := set(raw) - {*flags, "refresh_seconds"}:
        raise ConfigError(f"address_check: unknown keys {sorted(unknown)}")
    for key in flags:
        if not isinstance(raw.get(key, True), bool):
            raise ConfigError(f"address_check.{key} must be true or false")
    outside = raw.get("deny_private_outside", True)
    if env := os.environ.get("RELAY_DENY_PRIVATE_OUTSIDE"):  # the shipped file has the lab's setting; the installs switch it on with this
        if env not in ("true", "false"):
            raise ConfigError("RELAY_DENY_PRIVATE_OUTSIDE must be true or false")
        outside = env == "true"
    refresh = float(raw.get("refresh_seconds", 30))
    if not refresh > 0:
        raise ConfigError("address_check.refresh_seconds must be positive")
    return AddressCheckConfig(
        enabled=raw.get("enabled", True),
        deny_private_unlisted=raw.get("deny_private_unlisted", True),
        deny_private_outside=outside,
        refresh_seconds=refresh,
        deny_shared_zones=raw.get("deny_shared_zones", True),
    )


AGENT_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")  # no dots or colons: cannot be confused with an IP address
_TOKEN_RE = re.compile(r"[A-Za-z0-9._~-]{16,256}")         # characters that need no encoding in a URL
_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _parse_auth(raw: Any) -> AuthConfig:
    """The `auth` section. If the section is missing identity is off: session = source IP (old behaviour)."""
    raw = {} if raw is None else raw
    if not isinstance(raw, dict):
        raise ConfigError("auth must be a mapping")
    if unknown := set(raw) - {"unauthenticated", "agents"}:
        raise ConfigError(f"auth: unknown keys {sorted(unknown)}")
    policy = os.environ.get("RELAY_AUTH_UNAUTHENTICATED") or str(raw.get("unauthenticated", "session_by_ip"))
    if policy not in AUTH_POLICIES:
        raise ConfigError(f"auth.unauthenticated invalid: {policy} (options: {', '.join(AUTH_POLICIES)})")

    agents: dict[str, AgentIdentity] = {}
    hosts: dict[str, str] = {}
    owners: dict[bytes, str] = {}
    agents_raw = raw.get("agents") or {}
    if not isinstance(agents_raw, dict):
        raise ConfigError("auth.agents must be a mapping")
    for key, spec in agents_raw.items():
        name = str(key)
        where = f"auth.agents.{name}"
        if not AGENT_NAME_RE.fullmatch(name):
            raise ConfigError(f"{where}: invalid agent name (lowercase letters, digits, - and _; at most 32 characters)")
        spec = {} if spec is None else spec
        if not isinstance(spec, dict) or set(spec) - {"token_env", "token_sha256", "hosts"}:
            raise ConfigError(f"{where}: only the token_env, token_sha256 and hosts keys may be used")
        if "token_env" in spec and "token_sha256" in spec:
            raise ConfigError(f"{where}: token_env and token_sha256 cannot both be given")
        digest: bytes | None = None
        if "token_sha256" in spec:
            value = str(spec["token_sha256"]).strip().lower()
            if not _SHA256_RE.fullmatch(value):
                raise ConfigError(f"{where}.token_sha256 must be a 64-digit hexadecimal SHA-256 digest")
            digest = bytes.fromhex(value)
        elif "token_env" in spec:
            token = os.environ.get(str(spec["token_env"]), "")
            if token:  # empty or unset: agent passive. The key itself is never written to any message.
                if not _TOKEN_RE.fullmatch(token):
                    raise ConfigError(f"{where}: {spec['token_env']} must be at least 16 characters and contain only "
                                      "A-Z a-z 0-9 . _ ~ - (to generate: openssl rand -hex 24)")
                digest = hashlib.sha256(token.encode("ascii")).digest()
        if digest is not None:
            if digest in owners:
                raise ConfigError(f"auth.agents: {owners[digest]} and {name} use the same key")
            owners[digest] = name
        own = frozenset(_host_list(spec.get("hosts"), f"{where}.hosts"))
        for host in sorted(own):
            if host in hosts:
                raise ConfigError(f"auth.agents: {host} is bound to both {hosts[host]} and {name}")
            hosts[host] = name
        agents[name] = AgentIdentity(name=name, token_sha256=digest, hosts=own)
    return AuthConfig(unauthenticated=policy, agents=agents, hosts=hosts)


def _parse_anomaly(raw: dict[str, Any] | None) -> AnomalyConfig:
    raw = raw or {}
    if unknown := set(raw) - {"window_seconds", "max_connections", "max_new_hosts", "max_bytes", "max_refusals"}:
        raise ConfigError(f"anomaly: unknown keys {sorted(unknown)}")
    window = raw.get("window_seconds", 60)
    if not isinstance(window, (int, float)) or isinstance(window, bool) or window <= 0:
        raise ConfigError("anomaly.window_seconds: must be a positive number")
    limits = {}
    for key in ("max_connections", "max_new_hosts", "max_bytes", "max_refusals"):
        value = raw.get(key, 0)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ConfigError(f"anomaly.{key}: must be 0 or a positive integer")
        limits[key] = value
    return AnomalyConfig(window_seconds=float(window), **limits)


def parse_config(data: dict[str, Any]) -> RelayConfig:
    listen = _require(data, "listen", "config")
    port = int(_require(listen, "port", "listen"))
    if not 0 < port < 65536:
        raise ConfigError("listen.port invalid")

    mode = os.environ.get("RELAY_MODE") or _require(data, "mode", "config")
    if mode is False:
        mode = "off"  # YAML reads a bare `off` as false
    if mode not in MODES:
        raise ConfigError(f"mode invalid: {mode} (options: {', '.join(MODES)})")

    _known(data, {"listen", "mode", "baseline_allowlist", "connect_timeout_seconds", "events_path", "ctl_socket", "zones_state", "sessions_state",
                  "flow", "risk", "gate", "hold", "address_check", "auth", "anomaly", "sigma_dir", "events_max_bytes"}, "config")
    events_max = data.get("events_max_bytes", 1_000_000_000)
    if type(events_max) is not int or events_max < 0:
        raise ConfigError("events_max_bytes must be a whole number of bytes (0: no limit)")
    flow, gate = _parse_flow(_require(data, "flow", "config")), _parse_gate(_require(data, "gate", "config"))
    hardened = os.environ.get("RELAY_HARDENED") or "false"
    if hardened not in ("true", "false"):
        raise ConfigError("RELAY_HARDENED must be true or false")
    if hardened == "true":  # `strict` trusts nothing it did not see: every session counts as fooled and as knowing a secret, and TLS openings count
        flow = replace(flow, handshake_budget_bytes=0)
        gate = replace(gate, initial=frozenset({"untrusted", "sensitive"}))
    hold_raw = _require(data, "hold", "config")
    _known(hold_raw, set(HoldConfig.__slots__), "hold")
    hold = HoldConfig(
        quiet_ms=float(_require(hold_raw, "quiet_ms", "hold")),
        max_ms=float(_require(hold_raw, "max_ms", "hold")),
    )
    if not 0 < hold.quiet_ms <= hold.max_ms:
        raise ConfigError("hold: must satisfy 0 < quiet_ms <= max_ms")

    return RelayConfig(
        listen_hosts=_parse_listen_hosts(_require(listen, "host", "listen")),
        listen_port=port,
        mode=mode,
        baseline_allowlist=frozenset(_host_list(_require(data, "baseline_allowlist", "config"), "baseline_allowlist")),
        connect_timeout_seconds=float(_require(data, "connect_timeout_seconds", "config")),
        events_path=os.environ.get("RELAY_EVENTS_PATH") or str(_require(data, "events_path", "config")),
        ctl_socket=os.environ.get("RELAY_CTL_SOCKET") or str(_require(data, "ctl_socket", "config")),
        zones_state=os.environ.get("RELAY_ZONES_STATE") or data.get("zones_state") or None,
        sessions_state=os.environ.get("RELAY_SESSIONS_STATE") or data.get("sessions_state") or None,
        flow=flow,
        risk=_parse_risk(_require(data, "risk", "config")),
        gate=gate,
        hold=hold,
        address_check=_parse_address_check(data.get("address_check")),
        auth=_parse_auth(data.get("auth")),
        anomaly=_parse_anomaly(data.get("anomaly")),
        sigma_dir=os.environ.get("RELAY_SIGMA_DIR") or data.get("sigma_dir") or None,
        events_max_bytes=events_max,
    )


def parse_zones(data: dict[str, Any]) -> Zones:
    hosts: dict[str, Zone] = {}
    for zone in ZONES:
        for name in _host_list(data.get(zone), f"zones.{zone}"):
            if hosts.get(name, zone) != zone:
                raise ConfigError(f"zones: {name} is in both the {hosts[name]} and {zone} zones")
            hosts[name] = zone
    unknown = set(data) - set(ZONES) - {"default"}
    if unknown:
        raise ConfigError(f"zones: unknown keys {sorted(unknown)}")
    default = data.get("default", "external_sink")
    if default not in ZONES or default in ("canary", *REQUEST_ZONES):  # every unlisted host would quarantine the agent, or may read its requests
        raise ConfigError(f"zones.default invalid: {default}")
    return Zones(hosts=hosts, default=default)


def load_config(path: str | Path | None = None) -> RelayConfig:
    path = Path(path or os.environ.get("RELAY_CONFIG") or DEFAULT_CONFIG_PATH)
    return parse_config(_read_yaml(path))


def load_zones(path: str | Path | None = None) -> Zones:
    path = Path(path or os.environ.get("RELAY_ZONES") or DEFAULT_ZONES_PATH)
    return parse_zones(_read_yaml(path))


def save_zones(zones: Zones, path: str | Path) -> None:
    """Writes the zones as YAML atomically (no half-written file)."""
    body = "# Saved from the admin panel. If deleted, the list in RELAY_ZONES is used.\n"
    body += yaml.safe_dump(zones.to_dict(), allow_unicode=True, sort_keys=False)
    write_atomically(path, body)


def write_atomically(path: str | Path, body: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.stem}-", suffix=path.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
