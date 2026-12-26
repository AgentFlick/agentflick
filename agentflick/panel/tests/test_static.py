"""The panel page and the fonts served from the repository."""

import re

from agentflick.panel.main import STATIC


def test_index_served(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "AgentFlick" in res.text


def test_fonts_served_locally(client):
    res = client.get("/static/fonts/fonts.css")
    assert res.status_code == 200
    for line in res.text.splitlines():
        if "url(" in line:
            name = line.split('url("')[1].split('"')[0]
            assert (STATIC / "fonts" / name).is_file(), name


def test_page_loads_no_remote_resources():
    """The panel must look the same on a server with no internet access.

    Sample addresses in the text (the simulator's preset flows) are fine; what is checked is where the page loads
    its own resources (styles, scripts, images, fonts) from.
    """
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    loaders = re.findall(r'(?:src|href)\s*=\s*"([^"]+)"', page)
    remote = [u for u in loaders if re.match(r"(?:https?:)?//", u)]
    # Except links the user clicks: they go only to the host's own 127.0.0.1.
    assert all(u.startswith("http://127.0.0.1:") for u in remote), remote
    assert "@import" not in page


def test_page_explains_every_refusal_reason_the_relay_can_emit():
    """If the relay adds a new refusal reason, the panel must not leave it unexplained (the source of the misattribution findings)."""
    from agentflick.relay.events import REFUSAL_REASONS

    page = (STATIC / "index.html").read_text(encoding="utf-8")
    block = re.search(r"const REFUSED = \{(.*?)\};", page, flags=re.S).group(1)
    assert set(re.findall(r"^\s*([a-z_]+):", block, flags=re.M)) == set(REFUSAL_REASONS)


def test_page_does_not_blame_the_rule_for_other_refusals():
    """A canary or quarantine refusal was reported as "third flag in the session"; only the gate_block entry may say it."""
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert page.count("third flag in the session") == 1


def test_page_explains_every_limit_a_connection_can_be_cut_at():
    """Up to the limit the data did leave: for these cuts the page must not say "0 B" or "did not leave the network"."""
    from agentflick.relay.events import LIMIT_REASONS

    page = (STATIC / "index.html").read_text(encoding="utf-8")
    block = re.search(r"const LIMIT = \{(.*?)\};", page, flags=re.S).group(1)
    assert set(re.findall(r"^\s*([a-z_]+):", block, flags=re.M)) == set(LIMIT_REASONS)


def test_page_measures_what_left_before_a_cut():
    """A cut can come after a part was released: "0 B" must be a result there, not a constant."""
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert "0 B of application data" not in page
    assert page.count("sentBeforeCut(") == 2  # the headline and the report
