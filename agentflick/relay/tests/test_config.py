import copy

import pytest
import yaml

from agentflick.relay.config import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_ZONES_PATH,
    ConfigError,
    _read_yaml,
    load_config,
    load_zones,
    parse_config,
    parse_zones,
)
from agentflick.relay.proxy import Relay, _split_target


@pytest.fixture
def raw_config() -> dict:
    return yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))


def test_repo_config_loads(monkeypatch):
    monkeypatch.delenv("RELAY_EVENTS_PATH", raising=False)
    monkeypatch.delenv("RELAY_MODE", raising=False)
    cfg = load_config()
    assert cfg.mode == "strict", "a new installation protects without anybody choosing it"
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


def test_the_packaged_zone_list_is_the_empty_template(raw_config, caplog):
    """It was the lab's list: `pip install agentflick` in front of a real agent protected nothing, and tools.test silenced the warning."""
    packaged = load_zones(DEFAULT_ZONES_PATH)
    assert packaged.hosts == {} and packaged.default == "external_sink"
    assert packaged == load_zones(DEFAULT_ZONES_PATH.parents[2] / "deploy/zones.example.yaml")
    Relay(parse_config(raw_config), packaged)
    assert "NOT PROTECTING" in caplog.text


def test_lab_zones_cover_all_lab_hosts():
    zones = load_zones()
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


def test_a_host_twice_in_one_zone_is_harmless():
    assert parse_zones({"trusted": ["a.test", "A.test."]}).hosts == {"a.test": "trusted"}


@pytest.mark.parametrize("load, body", [
    (load_zones, "sensitive_source: [crm.test]\n# added later\nsensitive_source: [files.test]\n"),
    (load_config, DEFAULT_CONFIG_PATH.read_text(encoding="utf-8") + "\ngate:\n  audit: true\n"),
    # PyYAML up to 6.0.4 took both; since 6.0.5 it takes the last one here too. `<<: [*a, *b]` means both everywhere.
    (load_zones, "sensitive_source:\n  <<: {crm.test: x}\n  <<: {files.test: x}\n"),
])
def test_a_part_that_is_there_twice_is_an_error(tmp_path, load, body):
    """YAML takes the last one without a word: every host of the first list lost its protection."""
    (tmp_path / "file.yaml").write_text(body)
    with pytest.raises(ConfigError, match="file.yaml.* twice"):
        load(tmp_path / "file.yaml")


@pytest.mark.parametrize("body, is_", [
    ("a: &a {k: 1}\nb: &b\n  <<: *a\n  k: 2\nc:\n  <<: *b\n  k: 3\n", {"a": {"k": 1}, "b": {"k": 2}, "c": {"k": 3}}),
    ("x:\n  base: &base {k: 1}\n  own: &own\n    <<: *base\n    k: 2\nz:\n  <<: *own\n", {"x": {"base": {"k": 1}, "own": {"k": 2}}, "z": {"k": 2}}),
    ("a: &a {k: 1}\nb: &b {l: 2}\nc:\n  <<: [*a, *b]\n", {"a": {"k": 1}, "b": {"l": 2}, "c": {"k": 1, "l": 2}}),
])
def test_what_a_part_takes_from_another_is_not_there_twice(tmp_path, body, is_):
    (tmp_path / "file.yaml").write_text(body)
    assert _read_yaml(tmp_path / "file.yaml") == is_


@pytest.mark.parametrize("body", ["? [a.test]\n: x\n", "? {a.test: b}\n: x\n", "allowed: [a.test]\n? [b.test]\n: x\n"])
def test_a_name_that_is_a_list_is_an_error_with_the_name_of_the_file(tmp_path, body):
    (tmp_path / "file.yaml").write_text(body)
    with pytest.raises(ConfigError, match="file.yaml"):
        load_zones(tmp_path / "file.yaml")


@pytest.mark.parametrize("value, audit", [("1", True), ("True", True), ("on", True), ("0", False), ("false", False), ("off", False), ("nope", None)])
def test_a_misspelt_yes_or_no_is_an_error(raw_config, monkeypatch, value, audit):
    monkeypatch.setenv("RELAY_GATE_AUDIT", value)
    if audit is None:
        with pytest.raises(ConfigError, match="RELAY_GATE_AUDIT must be true or false"):
            parse_config(raw_config)
    else:
        assert parse_config(raw_config).gate.audit is audit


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


def test_lab_zones_cover_shop_and_rival_agent():
    zones = load_zones()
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
    assert parse_config(copy.deepcopy(raw_config)).listen_hosts == ("127.0.0.1",)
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


def test_gate_clean_fetch_bytes(raw_config, monkeypatch):
    monkeypatch.setenv("RELAY_GATE_EGRESS_BUDGET", "4096")
    assert parse_config(raw_config).gate.clean_fetch_bytes is None       # not set: the whole budget, as before the key existed
    for good in (0, 2048, 4096):
        raw_config["gate"]["clean_fetch_bytes"] = good
        assert parse_config(raw_config).gate.clean_fetch_bytes == good
    monkeypatch.setenv("RELAY_GATE_CLEAN_FETCH", "0")
    assert parse_config(raw_config).gate.clean_fetch_bytes == 0
    monkeypatch.delenv("RELAY_GATE_CLEAN_FETCH")
    for bad in (-1, "2k", 1.5, True, 4097):                              # 4097: more than the budget
        raw_config["gate"]["clean_fetch_bytes"] = bad
        with pytest.raises(ConfigError):
            parse_config(raw_config)


def test_gate_dest_budget(raw_config, monkeypatch):
    monkeypatch.setenv("RELAY_GATE_EGRESS_BUDGET", "4096")
    gate = parse_config(raw_config).gate
    assert (gate.dest_budget_bytes, gate.dest_budget_seconds, gate.dest_budget_enforce) == (262144, 86400, True)
    for key, values in {"dest_budget_bytes": (-1, "1m", True, 4095), "dest_budget_seconds": (0, "day", True), "dest_budget_enforce": (1, "yes")}.items():
        for bad in values:
            broken = copy.deepcopy(raw_config)
            broken["gate"][key] = bad
            with pytest.raises(ConfigError, match=key):
                parse_config(broken)
    for key in ("dest_budget_bytes", "dest_budget_seconds", "dest_budget_enforce"):
        del raw_config["gate"][key]
    assert parse_config(raw_config).gate.dest_budget_bytes == 0          # a config file from before the key existed


def test_gate_source_budget(raw_config, monkeypatch):
    assert parse_config(raw_config).gate.source_budget_bytes == 262144
    monkeypatch.setenv("RELAY_GATE_SOURCE_BUDGET", "0")
    assert parse_config(raw_config).gate.source_budget_bytes == 0
    monkeypatch.setenv("RELAY_GATE_SOURCE_BUDGET", "1 MB")
    with pytest.raises(ConfigError, match="source_budget_bytes"):
        parse_config(raw_config)
    monkeypatch.setenv("RELAY_GATE_SOURCE_BUDGET", "")
    for bad in (-1, "1m", True):
        raw_config["gate"]["source_budget_bytes"] = bad
        with pytest.raises(ConfigError, match="source_budget_bytes"):
            parse_config(raw_config)
    del raw_config["gate"]["source_budget_bytes"]
    assert parse_config(raw_config).gate.source_budget_bytes == 0        # a config file from before the key existed


def test_gate_opening_budget(raw_config):
    assert parse_config(raw_config).gate.opening_budget_bytes == 16384
    del raw_config["gate"]["opening_budget_bytes"]                   # a config file from before the key existed is limited too
    assert parse_config(raw_config).gate.opening_budget_bytes == 16384
    for bad in (-1, "16k", 1.5, True):
        broken = copy.deepcopy(raw_config)
        broken["gate"]["opening_budget_bytes"] = bad
        with pytest.raises(ConfigError, match="opening_budget_bytes"):
            parse_config(broken)


def test_gate_connection_cost(raw_config):
    assert parse_config(raw_config).gate.connection_cost_bytes == 64
    del raw_config["gate"]["connection_cost_bytes"]                  # a config file from before the key existed is charged too
    assert parse_config(raw_config).gate.connection_cost_bytes == 64
    for bad in (-1, "64", 1.5, True):
        broken = copy.deepcopy(raw_config)
        broken["gate"]["connection_cost_bytes"] = bad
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
    cfg = load_config(path)
    assert cfg.address_check.enabled
    assert 0 < cfg.events_max_bytes <= 100_000_000   # the log is in memory there


@pytest.mark.parametrize("value", [-1, "many", True, 1.5])
def test_log_limit_must_be_a_number_of_bytes(raw_config, value):
    assert parse_config(raw_config | {"events_max_bytes": 0}).events_max_bytes == 0                     # no limit, for who asks for it
    assert parse_config({k: v for k, v in raw_config.items() if k != "events_max_bytes"}).events_max_bytes == 1_000_000_000
    with pytest.raises(ConfigError, match="events_max_bytes"):
        parse_config(raw_config | {"events_max_bytes": value})


def test_an_install_switches_the_check_of_outside_names_on(raw_config, monkeypatch):
    """The file has the lab's setting; both installers set the variable (deploy/tests)."""
    for value, expected in (("true", True), ("false", False)):
        monkeypatch.setenv("RELAY_DENY_PRIVATE_OUTSIDE", value)
        assert parse_config(raw_config).address_check.deny_private_outside is expected
    monkeypatch.setenv("RELAY_DENY_PRIVATE_OUTSIDE", "yes")
    with pytest.raises(ConfigError, match="RELAY_DENY_PRIVATE_OUTSIDE"):
        parse_config(raw_config)


def test_config_older_than_shared_saas_keeps_its_strict_meaning(raw_config):
    old = copy.deepcopy(raw_config)
    del old["gate"]["flags"]["shared_saas"], old["risk"]["sink_scores"]["shared_saas"]
    cfg = parse_config(old)
    assert cfg.gate.flags["shared_saas"] == {"untrusted", "egress"}
    assert cfg.risk.sink_scores["shared_saas"] == cfg.risk.sink_scores["allowed"]


def test_canary_cannot_be_the_default_zone():
    with pytest.raises(ConfigError, match="default"):
        parse_zones({"default": "canary"})


def test_a_zone_list_without_private_data_is_recognised(raw_config):
    """The production template as it is copied: nothing raises `sensitive`, so no mode can stop a leak."""
    gate = parse_config(raw_config).gate
    template = load_zones(DEFAULT_ZONES_PATH.parents[2] / "deploy/zones.example.yaml")
    assert template.nothing_sensitive(gate)
    assert template.with_host("news.example", "untrusted_content").nothing_sensitive(gate)
    for zone in ("sensitive_source", "shared_store", "sensitive_write"):
        assert not template.with_host("crm.example", zone).nothing_sensitive(gate)
    assert not parse_zones({"default": "sensitive_source"}).nothing_sensitive(gate)
    raw_config["gate"]["initial"] = ["sensitive"]          # e.g. deploy/try-claude-code.sh
    assert not template.nothing_sensitive(parse_config(raw_config).gate)


@pytest.mark.parametrize("entry", ["*.corp.example", "https://crm.example/", "crm.example:443", "crm example", "bücher.example",
                                   "10.0.0.0/8", "a..example", "", None, {"crm.example": "our CRM"}])
def test_a_list_entry_that_can_never_match_is_an_error(raw_config, entry):
    """Such a line looked like protection and gave none. It even silenced the NOT PROTECTING warning."""
    for parse, raw in ((parse_zones, {"sensitive_source": [entry]}),
                       (parse_config, raw_config | {"baseline_allowlist": [entry]}),
                       (parse_config, raw_config | {"auth": {"agents": {"a": {"hosts": [entry]}}}})):
        with pytest.raises(ConfigError, match="can never match"):
            parse(raw)


def test_a_name_where_a_list_belongs_is_an_error(raw_config):
    """It was read letter by letter: agent `a` owned the hosts "c", "r" and "m"."""
    for parse, raw in ((parse_zones, {"sensitive_source": "crm"}), (parse_config, raw_config | {"baseline_allowlist": "crm"}),
                       (parse_config, raw_config | {"auth": {"agents": {"a": {"hosts": "crm"}}}})):
        with pytest.raises(ConfigError, match="must be a list"):
            parse(raw)


@pytest.mark.parametrize(("entry", "target"), [
    (" Crm.Example. ", "crm.example:443"), ("crm.example", "eu.CRM.example.:443"), ("10.0.0.5", "10.0.0.5:443"), ("my_db", "my_db:443"),
    ("0:0:0:0:0:0:0:1", "[::1]:443"), ("::1", "[0:0:0:0:0:0:0:1]:443"), ("xn--bcher-kva.example", "xn--bcher-kva.example:443")])
def test_an_entry_matches_what_a_connect_line_can_name(entry, target):
    host, _ = _split_target(target)
    assert parse_zones({"sensitive_source": [entry]}).zone_of(host) == "sensitive_source"


def test_mode_off_needs_no_quotes(raw_config, monkeypatch):
    monkeypatch.delenv("RELAY_MODE", raising=False)
    assert parse_config(raw_config | yaml.safe_load("mode: off")).mode == "off"       # YAML reads a bare `off` as false


@pytest.mark.parametrize("body", [b"sensitive_source: [crm.example", b"\xff\xfe\x00"])
def test_a_file_that_is_no_yaml_is_a_config_error_with_its_name(tmp_path, body):
    (tmp_path / "zones.yaml").write_bytes(body)
    with pytest.raises(ConfigError, match="zones.yaml"):
        load_zones(tmp_path / "zones.yaml")


def test_hardened_is_off_unless_asked_for(monkeypatch):
    assert load_config().gate.initial == frozenset()
    monkeypatch.setenv("RELAY_HARDENED", "true")
    cfg = load_config()
    assert cfg.gate.initial == {"untrusted", "sensitive"} and cfg.flow.handshake_budget_bytes == 0
    monkeypatch.setenv("RELAY_HARDENED", "yes")
    with pytest.raises(ConfigError, match="RELAY_HARDENED"):
        load_config()
