"""Loads and validates the relay configuration (config.yaml) and the target zones (zones.yaml)."""

from __future__ import annotations

import hashlib
import math
import os
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

from agentflick.inference.params import (FINISHED_MAX_BYTES, GATE_FLAGS, HANDSHAKE_BUDGET_BYTES, RISK_COMPONENTS, FlowParams,
                              GateParams, RiskParams)

Zone = Literal["untrusted_content", "sensitive_source", "external_sink", "allowed", "trusted", "agent",
               "sensitive_write", "shared_store", "shared_saas", "canary"]
# `trusted`: addresses counted neither as a sensitive source nor as an upload target. The agent's own infrastructure
# (model provider, log collector) goes here; data sent there does not trigger the rule.
ZONES: tuple[Zone, ...] = ("untrusted_content", "sensitive_source", "external_sink", "allowed", "trusted", "agent",
                           "sensitive_write", "shared_store", "shared_saas", "canary")
NO_FLAG_ZONES = frozenset({"trusted", "canary"})  # `canary` is never connected to: the relay refuses it and quarantines the session
MODES = ("off", "allowlist", "shield", "strict")
WILDCARD_HOSTS = frozenset({"0.0.0.0", "::", "*"})  # all interfaces
# Zones used for servers in the outside world. A name in these zones resolving to an internal network address
# (a name whose DNS is in someone else's hands pointing at an internal server) is refused in a real deployment.
OUTSIDE_ZONES = frozenset({"untrusted_content", "external_sink", "allowed", "shared_saas"})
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
        name = validate_host(host)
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


_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*")


def normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def validate_host(host: str) -> str:
    """Normalises a host name coming from administration; raises if it is not a valid DNS name."""
    name = normalize_host(str(host))
    if not name or len(name) > 253 or not _HOST_RE.fullmatch(name):
        raise ConfigError(f"Invalid address: \"{host}\". Example: crm.company.example")
    return name


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"file not found: {path}") from exc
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
    if "trusted" in sinks:  # this is exactly what the trusted zone means: data sent there is not counted
        raise ConfigError("risk.sink_scores: trusted cannot be an upload target")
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
    # `shared_saas` came later: a configuration without it keeps loading, with the zone's strict meaning.
    flags_raw = {"shared_saas": ["untrusted", "egress"]} | dict(_require(raw, "flags", "gate"))
    _known(raw, set(GateParams.__slots__), "gate")
    if bad := set(flags_raw) - set(ZONES):
        raise ConfigError(f"gate.flags: unknown zones {sorted(bad)}")
    if missing := set(ZONES) - NO_FLAG_ZONES - set(flags_raw):  # a zone with no entry would raise no flag: the gate would be open
        raise ConfigError(f"gate.flags: missing zones {sorted(missing)} (write [] for a zone that raises no flag)")
    flags = {zone: frozenset(str(f) for f in names or []) for zone, names in flags_raw.items()}
    if bad := set().union(*flags.values()) - set(GATE_FLAGS):
        raise ConfigError(f"gate.flags: unknown flags {sorted(bad)} (options: {', '.join(GATE_FLAGS)})")
    initial = frozenset(str(f) for f in _require(raw, "initial", "gate") or [])
    if bad := initial - set(GATE_FLAGS):
        raise ConfigError(f"gate.initial: unknown flags {sorted(bad)}")
    if len(initial) == len(GATE_FLAGS):
        raise ConfigError("gate.initial: all three flags cannot be given at once")
    budget = raw.get("egress_budget_bytes", 0)
    if env := os.environ.get("RELAY_GATE_EGRESS_BUDGET"):  # for measurement scripts, like RELAY_MODE
        budget = int(env) if env.isdigit() else env
    if not isinstance(budget, int) or isinstance(budget, bool) or budget < 0:
        raise ConfigError("gate.egress_budget_bytes: must be 0 or a positive integer")
    life = raw.get("session_budget_bytes", 0)
    if not isinstance(life, int) or isinstance(life, bool) or life < 0:
        raise ConfigError("gate.session_budget_bytes: must be 0 or a positive integer")
    if life and budget and life < budget:
        raise ConfigError("gate.session_budget_bytes: must not be smaller than gate.egress_budget_bytes")
    audit = raw.get("audit", False)
    if env := os.environ.get("RELAY_GATE_AUDIT"):
        audit = env.lower() in ("1", "true", "on")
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
    return GateParams(flags=flags, initial=initial, egress_budget_bytes=budget, session_budget_bytes=life, audit=audit,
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
    refresh = float(raw.get("refresh_seconds", 30))
    if not refresh > 0:
        raise ConfigError("address_check.refresh_seconds must be positive")
    return AddressCheckConfig(
        enabled=raw.get("enabled", True),
        deny_private_unlisted=raw.get("deny_private_unlisted", True),
        deny_private_outside=raw.get("deny_private_outside", True),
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
        own = frozenset(validate_host(h) for h in spec.get("hosts") or [])
        for host in sorted(own):
            if host in hosts:
                raise ConfigError(f"auth.agents: {host} is bound to both {hosts[host]} and {name}")
            hosts[host] = name
        agents[name] = AgentIdentity(name=name, token_sha256=digest, hosts=own)
    return AuthConfig(unauthenticated=policy, agents=agents, hosts=hosts)


def _parse_anomaly(raw: dict[str, Any] | None) -> AnomalyConfig:
    raw = raw or {}
    if unknown := set(raw) - {"window_seconds", "max_connections", "max_new_hosts", "max_bytes"}:
        raise ConfigError(f"anomaly: unknown keys {sorted(unknown)}")
    window = raw.get("window_seconds", 60)
    if not isinstance(window, (int, float)) or isinstance(window, bool) or window <= 0:
        raise ConfigError("anomaly.window_seconds: must be a positive number")
    limits = {}
    for key in ("max_connections", "max_new_hosts", "max_bytes"):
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

    mode = os.environ.get("RELAY_MODE") or str(_require(data, "mode", "config"))
    if mode not in MODES:
        raise ConfigError(f"mode invalid: {mode} (options: {', '.join(MODES)})")

    _known(data, {"listen", "mode", "baseline_allowlist", "connect_timeout_seconds", "events_path", "ctl_socket", "zones_state", "sessions_state",
                  "flow", "risk", "gate", "hold", "address_check", "auth", "anomaly", "sigma_dir"}, "config")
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
        baseline_allowlist=frozenset(normalize_host(h) for h in _require(data, "baseline_allowlist", "config")),
        connect_timeout_seconds=float(_require(data, "connect_timeout_seconds", "config")),
        events_path=os.environ.get("RELAY_EVENTS_PATH") or str(_require(data, "events_path", "config")),
        ctl_socket=os.environ.get("RELAY_CTL_SOCKET") or str(_require(data, "ctl_socket", "config")),
        zones_state=os.environ.get("RELAY_ZONES_STATE") or data.get("zones_state") or None,
        sessions_state=os.environ.get("RELAY_SESSIONS_STATE") or data.get("sessions_state") or None,
        flow=_parse_flow(_require(data, "flow", "config")),
        risk=_parse_risk(_require(data, "risk", "config")),
        gate=_parse_gate(_require(data, "gate", "config")),
        hold=hold,
        address_check=_parse_address_check(data.get("address_check")),
        auth=_parse_auth(data.get("auth")),
        anomaly=_parse_anomaly(data.get("anomaly")),
        sigma_dir=os.environ.get("RELAY_SIGMA_DIR") or data.get("sigma_dir") or None,
    )


def parse_zones(data: dict[str, Any]) -> Zones:
    hosts: dict[str, Zone] = {}
    for zone in ZONES:
        for host in data.get(zone) or []:
            name = normalize_host(str(host))
            if name in hosts:
                raise ConfigError(f"zones: {name} is in both the {hosts[name]} and {zone} zones")
            hosts[name] = zone
    unknown = set(data) - set(ZONES) - {"default"}
    if unknown:
        raise ConfigError(f"zones: unknown keys {sorted(unknown)}")
    default = data.get("default", "external_sink")
    if default not in ZONES or default == "canary":  # every unlisted host would quarantine the agent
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
    body = "# Saved from the admin panel. If deleted, agentflick/relay/zones.yaml is used.\n"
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
