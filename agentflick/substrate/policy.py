"""EgressPolicy decision at the ClientHello, as Substrate's own dataplane makes it.

Mirrors match_tls_sni (cmd/dataplane/envoy/dynamic-modules/egress-policy) over the rules compiled by
internal/egresspolicy: a TLS connection is allowed when an https or tls_passthrough rule has a hostname
pattern matching the SNI and a port matching the dialed port. http rules never authorize TLS.
Rules are the EgressPolicy proto as a dict (field names as in the proto: http, https, tls_passthrough).
Precedence picks MITM (https) or passthrough; an https connection is terminated by agentflick.substrate.mitm.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qsl

TLS_KINDS = ("https", "tls_passthrough")
DEFAULT_PORT = {"https": 443, "http": 80}  # tls_passthrough has no default: a rule without ports is invalid
OTHER_KEY = re.compile(r"(?!:).*(?:auth|cookie|token|secret|credential|passw|jwt|sessionid|(?<![a-z])sid$|honeycomb-team|(?<!idempotency-)key)")  # not `:authority`
# Whole names, with `-` as `_`: a pattern would also stop `pageToken` and `sort_key`. The last two lines: addresses that somebody signed (AWS, Google, Azure).
KEY_PARAMETERS = {  # in lower case and without `-` and `_`: `accessToken` is `access_token`
    "key", "apikey", "xapikey", "xgoogapikey", "accesskey", "accesskeyid", "appkey", "applicationkey", "authkey", "consumerkey", "secretkey", "userkey",
    "subscriptionkey", "ocpapimsubscriptionkey", "secret", "apisecret", "appsecret", "clientsecret", "consumersecret", "password", "auth", "authorization",
    "token", "accesstoken", "apitoken", "authtoken", "bearertoken", "feedtoken", "idtoken", "jobtoken", "jwt", "oauthtoken", "personalaccesstoken",
    "privatetoken", "rsstoken", "sessiontoken", "tokenauth", "wstoken", "signature", "sig", "xamzsignature", "xamzcredential", "xamzsecuritytoken",
    "awsaccesskeyid", "xgoogsignature", "xgoogcredential", "googleaccessid", "keypairid"}


def normalize_hostname(raw: str) -> str | None:
    """Lowercase, one trailing dot stripped, a DNS-1123 subdomain whose last label is not all digits."""
    name = raw.lower()
    name = name[:-1] if name.endswith(".") else name
    if not name or len(name) > 253:
        return None
    for label in name.split("."):
        if not label or len(label) > 63 or not (label[0].isalnum() and label[-1].isalnum()) or \
                not all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in label):
            return None
    return None if name.rsplit(".", 1)[-1].isdigit() else name


def host_matches(pattern: str, host: str) -> bool:
    """'*' every name; '*.example.com' exactly one non-empty leftmost label; else the exact name."""
    if not host:
        return False
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        label, dot, rest = host.partition(".")
        return bool(label) and dot == "." and rest == pattern[2:]
    return host == pattern


def _port_ok(kind: str, ports: dict[str, Any] | None, port: int) -> bool:
    if ports is None:
        return DEFAULT_PORT.get(kind) == port
    if "all" in ports:
        return "numbers" not in ports  # both set is invalid: fail closed
    return port in ports.get("numbers", [])


def _rank(kind: str, pattern: str, ports: dict[str, Any] | None) -> tuple[int, int]:
    name = 2 if pattern == "*" else 1 if pattern.startswith("*.") else 0
    return name, 1 if ports is not None and "all" in ports else 0


def _matches(rules: list[dict[str, Any]], kinds: tuple[str, ...], host: str, port: int):
    """(rank, policy order, kind, body) for each pattern that matches, like egresspolicy.buildDataplaneRules."""
    for i, rule in enumerate(rules):
        for kind in kinds:
            body = rule.get(kind) if isinstance(rule, dict) else None
            if body is None or not _port_ok(kind, body.get("ports"), port):
                continue
            for pattern in body.get("hostnames", []):
                if host_matches(pattern, host):
                    yield _rank(kind, pattern, body.get("ports")), i, kind, body


def decide_tls(rules: list[dict[str, Any]], sni: str, port: int) -> tuple[str, dict[str, Any]] | None:
    """The deciding https or tls_passthrough rule for a ClientHello, or None (match_tls_sni).

    Most specific pattern first (exact, then '*.x', then '*'), then named ports before all ports, ties in
    policy order. Returns (kind, rule body): kind "https" means the gateway terminates TLS (MITM).
    """
    best = min(_matches(rules, TLS_KINDS, sni, port), default=None, key=lambda m: (m[0], m[1]))
    return (best[2], best[3]) if best else None


def decide_request(rules: list[dict[str, Any]], host: str, port: int) -> dict[str, Any] | None:
    """The deciding https rule for a decrypted request's authority (EvaluateRequest with decrypted=True)."""
    best = min(_matches(rules, ("https",), host, port), default=None, key=lambda m: (m[0], m[1]))
    return best[3] if best else None


def deciding_rules(rules: list[dict[str, Any]], host: str) -> list[dict[str, Any]]:
    """The http and https rules that decide about this host at one port or another: for a front end that is not told which."""
    named = {n for rule in rules for body in rule.values() for n in ((body or {}).get("ports") or {}).get("numbers", ())}
    best = [min(_matches(rules, (kind,), host, port), default=None, key=lambda m: (m[0], m[1]))
            for kind in DEFAULT_PORT for port in {*named, *DEFAULT_PORT.values(), 0}]  # 0: all others
    return [m[3] for m in best if m]


def agents_keys(rules: Iterable[dict[str, Any]], headers: Iterable[str], target: str) -> tuple[list[str], bool]:
    """Keys of the agent's own in a request to a host whose key one of these rules sets: (headers to drop, whether the address has one).

    With a key of the attacker's own the same host is the attacker's account, so where a rule sets the key no other one passes.
    shortcut: by name only, so a key in the body or under an unusual name passes; upgrade to a list of the headers that may pass."""
    ours = {e["header"].lower() for rule in rules for e in (rule.get("effects") or {}).get("replace_headers", ())}
    if not ours:
        return [], False
    query = parse_qsl(target.partition("?")[2].replace(";", "&"), keep_blank_values=True)
    return [h for h in headers if h not in ours and OTHER_KEY.match(h)], any(re.sub(r"[-_]", "", name.lower()) in KEY_PARAMETERS for name, _ in query)


def allows_tls(rules: list[dict[str, Any]], sni: str, port: int) -> bool:
    return decide_tls(rules, sni, port) is not None
