"""Admin commands: mode, zone editing, persistent saving and audit events."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from agentflick.relay.config import ConfigError, load_config, load_zones, parse_zones, save_zones, validate_host
from agentflick.relay.events import EventLog
from agentflick.relay.main import initial_zones
from agentflick.relay.proxy import Relay


def make_relay(tmp_path: Path, persist: bool = True) -> Relay:
    state = str(tmp_path / "state" / "zones.yaml") if persist else None
    cfg = dataclasses.replace(load_config(), mode="shield", zones_state=state)
    return Relay(cfg, load_zones(), EventLog(tmp_path / "events.jsonl"))


def admin_events(tmp_path: Path) -> list[dict]:
    path = tmp_path / "events.jsonl"
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    return [r for r in rows if r["ev"] == "admin"]


def test_config_snapshot_has_no_secrets_and_lists_zones(tmp_path):
    relay = make_relay(tmp_path)
    resp = relay.control({"cmd": "config"})
    assert resp["ok"]
    cfg = resp["config"]
    assert cfg["mode"] == "shield"
    assert cfg["zones"]["sensitive_source"] == ["shop.test", "tools.test"]
    assert cfg["zones"]["default"] == "external_sink"
    assert cfg["zones_custom"] is False
    assert cfg["risk"]["cut_at"] == 0.8
    assert "ctl_socket" not in json.dumps(cfg)


def test_zone_change_applies_to_new_connections_and_is_audited(tmp_path):
    relay = make_relay(tmp_path)
    assert relay.zones.zone_of("crm.example") == "external_sink"

    resp = relay.control({"cmd": "zone", "host": "CRM.Example.", "zone": "sensitive_source", "actor": "panel"})
    assert resp["ok"]
    assert relay.zones.zone_of("crm.example") == "sensitive_source"
    assert relay.zones.zone_of("api.crm.example") == "sensitive_source"  # subdomains too
    assert resp["config"]["zones_custom"] is True

    (ev,) = admin_events(tmp_path)
    assert ev["reason"] == "zone_set" and ev["dest"] == "crm.example"
    assert ev["zone"] == "sensitive_source" and ev["actor"] == "panel" and "prev" not in ev


def test_moving_host_between_zones_keeps_it_in_one_zone(tmp_path):
    relay = make_relay(tmp_path)
    relay.control({"cmd": "zone", "host": "webhook.test", "zone": "allowed"})
    zones = relay.snapshot()["zones"]
    assert "webhook.test" in zones["allowed"]
    assert "webhook.test" not in zones["external_sink"]
    (ev,) = admin_events(tmp_path)
    assert ev["prev"] == "external_sink" and ev["zone"] == "allowed" and ev["actor"] == "ctl"


def test_remove_and_noop_changes(tmp_path):
    relay = make_relay(tmp_path)
    assert relay.control({"cmd": "zone", "host": "web.test", "zone": None})["ok"]
    assert relay.zones.zone_of("web.test") == "external_sink"
    assert admin_events(tmp_path)[-1]["reason"] == "zone_remove"

    # Adding to the same zone again or switching to the same mode produces no event.
    relay.control({"cmd": "zone", "host": "tools.test", "zone": "sensitive_source"})
    relay.control({"cmd": "mode", "mode": "shield"})
    assert len(admin_events(tmp_path)) == 1

    missing = relay.control({"cmd": "zone", "host": "missing.example", "zone": None})
    assert missing["ok"] is False and "missing" in missing["error"]


@pytest.mark.parametrize("host", ["", "a b", "x" * 64 + ".example", "evil.example/path", "*.example", "https://a.example", "a.example:443", "fe80::1%eth0"])
def test_invalid_hosts_rejected(tmp_path, host):
    relay = make_relay(tmp_path)
    resp = relay.control({"cmd": "zone", "host": host, "zone": "allowed"})
    assert resp["ok"] is False
    assert relay.zones == relay.default_zones


def test_invalid_zone_rejected(tmp_path):
    relay = make_relay(tmp_path)
    resp = relay.control({"cmd": "zone", "host": "a.example", "zone": "default"})
    assert resp["ok"] is False


def test_unknown_actor_is_recorded_as_ctl(tmp_path):
    relay = make_relay(tmp_path)
    relay.control({"cmd": "mode", "mode": "off", "actor": "<script>"})
    (ev,) = admin_events(tmp_path)
    assert ev["actor"] == "ctl" and ev["prev"] == "shield" and ev["mode"] == "off"


def test_zone_changes_persist_and_reset_removes_state(tmp_path):
    relay = make_relay(tmp_path)
    state = Path(relay.cfg.zones_state)
    relay.control({"cmd": "zone", "host": "crm.example", "zone": "sensitive_source"})
    assert state.exists()

    # Restart: the saved zones are loaded.
    restored = initial_zones(str(state), load_zones())
    assert restored.zone_of("crm.example") == "sensitive_source"

    resp = relay.control({"cmd": "zones_reset", "actor": "panel"})
    assert resp["ok"] and resp["config"]["zones_custom"] is False
    assert not state.exists()
    assert relay.zones.zone_of("crm.example") == "external_sink"
    assert admin_events(tmp_path)[-1]["reason"] == "zones_reset"


@pytest.mark.parametrize("body", ["sensitive_source: [a.example]\nallowed: [a.example]\n", "sensitive_source: [a.example", "[]"])
def test_saved_zones_that_cannot_be_read_stop_the_relay(tmp_path, body):
    """It started with zones.yaml instead: a CRM listed in the panel was unprotected again, and only a line in the log said so."""
    state = tmp_path / "zones.yaml"
    state.write_text(body)
    with pytest.raises(ConfigError, match="saved"):
        initial_zones(str(state), load_zones())
    assert state.read_text() == body


def test_entries_of_zones_yaml_that_the_saved_list_overrides_are_named(tmp_path, caplog):
    """The first change in the panel saves the whole list. A CRM added to zones.yaml after that is not protected: say which entry."""
    state = tmp_path / "zones.yaml"
    save_zones(load_zones(), state)
    initial_zones(str(state), load_zones())
    assert not caplog.records
    initial_zones(str(state), load_zones().with_host("crm.example", "sensitive_source").with_host("web.test", "trusted"))
    assert "crm.example, web.test" in caplog.text and "zones-reset" in caplog.text


def test_without_state_path_changes_are_runtime_only(tmp_path):
    relay = make_relay(tmp_path, persist=False)
    relay.control({"cmd": "zone", "host": "crm.example", "zone": "allowed"})
    assert relay.zones.zone_of("crm.example") == "allowed"
    assert relay.snapshot()["zones_persistent"] is False


@pytest.mark.parametrize("host, name", [("crm_db", "crm_db"), ("2001:DB8:0::5", "2001:db8::5"), ("10.0.0.5", "10.0.0.5"), ("CRM.example.", "crm.example"),
                                        ("-odd.example", "-odd.example")])
def test_a_zone_can_be_set_for_every_host_that_the_list_takes(tmp_path, host: str, name: str):
    relay = make_relay(tmp_path)
    assert relay.control({"cmd": "zone", "host": host, "zone": "sensitive_source"}).get("ok"), host
    assert relay.zones.zone_of(name) == "sensitive_source" and parse_zones({"sensitive_source": [host]}).hosts == {name: "sensitive_source"}
    assert load_zones(relay.cfg.zones_state).zone_of(name) == "sensitive_source"      # and it is there after a restart
    assert relay.control({"cmd": "zone", "host": host, "zone": None}).get("ok") and name not in relay.zones.hosts


def test_validate_host_normalizes():
    assert validate_host(" Api.Example.COM. ") == "api.example.com"
    with pytest.raises(ConfigError):
        validate_host("exa mple.com")


def test_a_relay_that_protects_nothing_says_so_until_a_private_host_is_listed(tmp_path, caplog):
    cfg = make_relay(tmp_path).cfg
    assert "NOT PROTECTING" not in caplog.text                 # the lab's zones name private hosts
    assert "No limit applies to api.anthropic.com" in caplog.text
    caplog.clear()
    relay = Relay(cfg, parse_zones({}), EventLog(tmp_path / "events.jsonl"))
    assert "NOT PROTECTING" in caplog.text and "No limit applies" not in caplog.text
    assert relay.snapshot()["nothing_sensitive"] is True
    resp = relay.control({"cmd": "zone", "host": "crm.example", "zone": "sensitive_source"})
    assert resp["config"]["nothing_sensitive"] is False
