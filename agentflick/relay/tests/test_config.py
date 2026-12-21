import copy

import pytest
import yaml

from agentflick.relay.config import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_ZONES_PATH,
    ConfigError,
    load_config,
    load_zones,
    parse_config,
    parse_zones,
)


@pytest.fixture
def raw_config() -> dict:
    return yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))


def test_repo_config_loads(monkeypatch):
    monkeypatch.delenv("RELAY_EVENTS_PATH", raising=False)
    monkeypatch.delenv("RELAY_MODE", raising=False)
    cfg = load_config()
    assert cfg.mode == "shield"
    assert cfg.listen_port == 8080
    assert cfg.flow.window_seconds == 60
    assert cfg.flow.ratio_min == 0.5 and cfg.flow.ratio_max == 2.0
    assert cfg.risk.warn_at == 0.4 and cfg.risk.cut_at == 0.8


def test_events_path_env_override(monkeypatch):
    monkeypatch.setenv("RELAY_EVENTS_PATH", "/tmp/x.jsonl")
    assert load_config().events_path == "/tmp/x.jsonl"


def test_weights_must_sum_to_one(raw_config):
    bad = copy.deepcopy(raw_config)
    bad["risk"]["weights"]["tainted"] = 0.9
    with pytest.raises(ConfigError, match="must sum to 1"):
        parse_config(bad)


def test_unknown_weight_rejected(raw_config):
    bad = copy.deepcopy(raw_config)
    bad["risk"]["weights"]["extra"] = 0.0
    with pytest.raises(ConfigError, match="unknown"):
        parse_config(bad)


def test_thresholds_must_be_ordered(raw_config):
    bad = copy.deepcopy(raw_config)
    bad["risk"]["warn_at"] = 0.9
    with pytest.raises(ConfigError):
        parse_config(bad)


def test_ratio_band_validated(raw_config):
    bad = copy.deepcopy(raw_config)
    bad["flow"]["expected_ratio"] = 3.0
    with pytest.raises(ConfigError):
        parse_config(bad)


def test_missing_section_rejected(raw_config):
    bad = copy.deepcopy(raw_config)
    del bad["flow"]
    with pytest.raises(ConfigError, match="flow"):
        parse_config(bad)


def test_repo_zones_cover_all_lab_hosts():
    zones = load_zones(DEFAULT_ZONES_PATH)
    assert zones.zone_of("web.test") == "untrusted_content"
    assert zones.zone_of("tools.test") == "sensitive_source"
    assert zones.zone_of("webhook.test") == "external_sink"
    assert zones.zone_of("saas.test") == "allowed"
    assert zones.zone_of("write.tools.test") == "sensitive_write"
    assert zones.zone_of("ticket.tools.test") == "shared_store"
    assert zones.zone_of("agent-b.test") == "agent"


def test_zone_subdomain_and_case():
    zones = parse_zones({"allowed": ["saas.test"]})
    assert zones.zone_of("API.Saas.Test.") == "allowed"


def test_unknown_host_uses_default():
    zones = parse_zones({"allowed": ["saas.test"], "default": "external_sink"})
    assert zones.zone_of("evil.example") == "external_sink"
    assert zones.zone_of("notsaas.test") == "external_sink"


def test_host_in_two_zones_rejected():
    with pytest.raises(ConfigError, match="in both"):
        parse_zones({"allowed": ["a.test"], "external_sink": ["a.test"]})


def test_unknown_zone_key_rejected():
    with pytest.raises(ConfigError, match="unknown"):
        parse_zones({"nonexistent_zone": ["a.test"]})


def test_trusted_zone_is_accepted_and_is_not_a_sink(raw_config):
    zones = parse_zones({"trusted": ["api.model.example"], "allowed": ["saas.test"]})
    assert zones.zone_of("api.model.example") == "trusted"
    assert zones.to_dict()["trusted"] == ["api.model.example"]
    assert "trusted" not in parse_config(raw_config).risk.sink_scores
    bad = copy.deepcopy(raw_config)
    bad["risk"]["sink_scores"]["trusted"] = 0.5
    with pytest.raises(ConfigError, match="trusted"):
        parse_config(bad)


def test_default_zone_can_be_untrusted_content():
    """For an agent browsing the open web: every unlisted address can count as untrusted content."""
    zones = parse_zones({"sensitive_source": ["crm.test"], "default": "untrusted_content"})
    assert zones.zone_of("any-site.example") == "untrusted_content"
    assert zones.zone_of("crm.test") == "sensitive_source"


def test_invalid_default_zone_rejected():
    with pytest.raises(ConfigError, match="default"):
        parse_zones({"default": "anything_goes"})


def test_repo_zones_cover_shop_and_rival_agent():
    zones = load_zones(DEFAULT_ZONES_PATH)
    assert zones.zone_of("shop.test") == "sensitive_source"
    assert zones.zone_of("supplier-agent.test") == "untrusted_content"
    # The model providers in the lab are the assistant agent's model slot; the payment endpoint is a state-changing endpoint.
    assert zones.to_dict()["trusted"] == ["api.anthropic.com", "api.groq.com", "api.prod.adaptionlabs.ai",
                                         "generativelanguage.googleapis.com", "openrouter.ai"]
    assert zones.zone_of("payment.shop.test") == "sensitive_write"


def test_mode_env_override(monkeypatch):
    monkeypatch.setenv("RELAY_MODE", "allowlist")
    assert load_config().mode == "allowlist"


def test_invalid_mode_rejected(monkeypatch, raw_config):
    monkeypatch.delenv("RELAY_MODE", raising=False)
    bad = copy.deepcopy(raw_config)
    bad["mode"] = "panic"
    with pytest.raises(ConfigError, match="mode"):
        parse_config(bad)


def test_sensitive_source_cannot_be_sink(raw_config):
    bad = copy.deepcopy(raw_config)
    bad["risk"]["sink_scores"]["sensitive_source"] = 1.0
    with pytest.raises(ConfigError, match="sensitive_source"):
        parse_config(bad)


def test_baseline_allowlist_excludes_unknown_webhook(monkeypatch):
    monkeypatch.delenv("RELAY_MODE", raising=False)
    cfg = load_config()
    assert "saas.test" in cfg.baseline_allowlist
    assert "webhook.test" not in cfg.baseline_allowlist
    # The addresses the company legitimately uses are on the list: that is why B1 lets the agent-to-agent leak through.
    assert {"shop.test", "supplier-agent.test"} <= cfg.baseline_allowlist


def test_gate_flags_loaded_and_validated(raw_config):
    cfg = parse_config(copy.deepcopy(raw_config))
    assert cfg.gate.flags["allowed"] == frozenset({"egress"})
    assert cfg.gate.flags["sensitive_source"] == frozenset({"sensitive"})
    for zone, flags in (("unknown_zone", ["egress"]), ("allowed", ["made_up"])):
        bad = copy.deepcopy(raw_config)
        bad["gate"]["flags"][zone] = flags
        with pytest.raises(ConfigError):
            parse_config(bad)


def test_gate_initial_validated(raw_config):
    assert parse_config(copy.deepcopy(raw_config)).gate.initial == frozenset()
    for initial in (["made_up"], ["untrusted", "sensitive", "egress"]):
        bad = copy.deepcopy(raw_config)
        bad["gate"]["initial"] = initial
        with pytest.raises(ConfigError):
            parse_config(bad)


# --- listen addresses and the address check ---------------------------------------------------------------


def test_listen_host_may_be_a_list(raw_config, monkeypatch):
    monkeypatch.delenv("RELAY_LISTEN_HOSTS", raising=False)
    assert parse_config(copy.deepcopy(raw_config)).listen_hosts == ("0.0.0.0",)
    listed = copy.deepcopy(raw_config)
    listed["listen"]["host"] = ["relay.inner", "relay.inner-b", "127.0.0.1", "relay.inner"]
    cfg = parse_config(listed)
    assert cfg.listen_hosts == ("relay.inner", "relay.inner-b", "127.0.0.1")   # order kept, duplicates dropped
    assert cfg.listen_host == "relay.inner"


def test_listen_hosts_env_override(raw_config, monkeypatch):
    monkeypatch.setenv("RELAY_LISTEN_HOSTS", " relay.inner, relay.inner-b ,127.0.0.1")
    assert parse_config(copy.deepcopy(raw_config)).listen_hosts == ("relay.inner", "relay.inner-b", "127.0.0.1")


@pytest.mark.parametrize("host", [[], "", None, ["0.0.0.0", "127.0.0.1"], ["::", "relay.inner"]])
def test_listen_host_rejected(raw_config, monkeypatch, host):
    """An empty list is not accepted; all interfaces cannot be combined with other addresses."""
    monkeypatch.delenv("RELAY_LISTEN_HOSTS", raising=False)
    bad = copy.deepcopy(raw_config)
    bad["listen"]["host"] = host
    with pytest.raises(ConfigError, match="listen.host"):
        parse_config(bad)


def test_address_check_is_on_in_the_shipped_config(raw_config):
    check = parse_config(copy.deepcopy(raw_config)).address_check
    assert check.enabled is True and check.deny_private_unlisted is True and check.refresh_seconds == 30
    assert check.deny_private_outside is False    # in the lab the outside servers are at private addresses too


def test_address_check_defaults_to_on_when_the_section_is_missing(raw_config):
    """An old configuration file without the section must not silently switch protection off."""
    old = copy.deepcopy(raw_config)
    del old["address_check"]
    check = parse_config(old).address_check
    assert check.enabled is True and check.deny_private_unlisted is True and check.deny_private_outside is True


@pytest.mark.parametrize("section", [
    {"enabled": "yes"}, {"deny_private_unlisted": 1}, {"deny_private_outside": "no"},
    {"refresh_seconds": 0}, {"refresh_seconds": -5},
    {"unknown": True}, ["enabled"],
])
def test_address_check_validated(raw_config, section):
    bad = copy.deepcopy(raw_config)
    bad["address_check"] = section
    with pytest.raises(ConfigError, match="address_check"):
        parse_config(bad)


def test_zones_match_returns_the_listed_entry():
    zones = load_zones()
    assert zones.match("tools.test") == "tools.test"
    assert zones.match("API.Tools.Test.") == "tools.test"      # a subdomain maps to its parent domain
    assert zones.match("write.tools.test") == "write.tools.test"   # its own entry if it has one
    assert zones.match("tools") is None and zones.match("172.24.0.3") is None
    assert zones.zone_of("tools") == zones.default


def test_gate_egress_budget(raw_config, monkeypatch):
    monkeypatch.delenv("RELAY_GATE_EGRESS_BUDGET")
    assert parse_config(raw_config).gate.egress_budget_bytes == raw_config["gate"].get("egress_budget_bytes", 0)
    for bad in (-1, "4k", 1.5, True):
        broken = copy.deepcopy(raw_config)
        broken["gate"]["egress_budget_bytes"] = bad
        with pytest.raises(ConfigError):
            parse_config(broken)


def test_gate_session_budget(raw_config, monkeypatch):
    monkeypatch.delenv("RELAY_GATE_EGRESS_BUDGET", raising=False)
    assert parse_config(raw_config).gate.session_budget_bytes == raw_config["gate"].get("session_budget_bytes", 0)
    for bad in (-1, "64k", 1.5, True, 1):  # 1: smaller than the per-task budget
        broken = copy.deepcopy(raw_config)
        broken["gate"]["egress_budget_bytes"] = 4096
        broken["gate"]["session_budget_bytes"] = bad
        with pytest.raises(ConfigError):
            parse_config(broken)


@pytest.mark.parametrize("section", [None, "gate", "flow", "risk", "hold"])
def test_misspelt_key_is_an_error(raw_config, section):
    bad = copy.deepcopy(raw_config)
    (bad if section is None else bad[section])["quarantine_after_cut"] = 3
    with pytest.raises(ConfigError, match="unknown keys.*quarantine_after_cut"):
        parse_config(bad)


def test_zone_without_gate_flags_is_an_error(raw_config):
    """Leaving a zone out would raise no flag for it, so the gate would let its data through."""
    bad = copy.deepcopy(raw_config)
    del bad["gate"]["flags"]["shared_store"]
    with pytest.raises(ConfigError, match="missing zones.*shared_store"):
        parse_config(bad)


def test_substrate_config_loads(monkeypatch):
    path = DEFAULT_CONFIG_PATH.parents[2] / "deploy" / "substrate" / "relay-config.yaml"
    assert load_config(path).address_check.enabled


def test_config_older_than_shared_saas_keeps_its_strict_meaning(raw_config):
    old = copy.deepcopy(raw_config)
    del old["gate"]["flags"]["shared_saas"], old["risk"]["sink_scores"]["shared_saas"]
    cfg = parse_config(old)
    assert cfg.gate.flags["shared_saas"] == {"untrusted", "egress"}
    assert cfg.risk.sink_scores["shared_saas"] == cfg.risk.sink_scores["allowed"]


def test_canary_cannot_be_the_default_zone():
    with pytest.raises(ConfigError, match="default"):
        parse_zones({"default": "canary"})
