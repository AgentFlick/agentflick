# Examples

Every example here runs offline and is checked by `examples/tests`. Run them from the repository root after
`pip install -e ".[substrate]"` (the extra brings `cryptography`, which `leak_demo.py` uses for its test certificates).

| Example | Shows |
|---|---|
| [`decide.py`](decide.py) | The decision engine as a library: which sequence of connections is opened, guarded, refused or cut |
| [`leak_demo.py`](leak_demo.py) | An ordinary Python program behind the relay: the same leak with protection off, with the sensor, with the gate |
| [`task_boundary.py`](task_boundary.py) | Telling the relay where one task ends, so that a long-running agent does not collect flags |
| [`reader.py`](reader.py) | A throwaway reader: the agent with the secrets gets a checked answer about a page (yes/no, a number, a choice), never its text |
| [`reader_tool.py`](reader_tool.py) | The same for an agent behind the gateway on Substrate: another agent as a tool (MCP), whose answers the gateway holds to a number, a date or a yes. Needs a certificate and a command that is the reader |
| [`zones/`](zones) | Zone files for a support agent, a coding agent, a research agent and Claude Code (`deploy/try-claude-code.sh` runs it behind the relay on your own computer and counts what the gate stops) |
| [`skills/`](skills) | Skill files to try the scanner on: one clean, four that hide something |
| [`mcp/`](mcp) | The same MCP server before and after a "rug pull" |
| [`scan-skills.yml`](scan-skills.yml) | GitHub Actions job that fails a pull request with a poisoned skill |
| [`prometheus-alerts.yml`](prometheus-alerts.yml) | Alert rules for the panel's `/metrics` |

```bash
python examples/decide.py
python examples/leak_demo.py
python examples/reader.py
python -m agentflick.scanner examples/skills
python -m agentflick.scanner mcp examples/mcp/tools.json --pins /tmp/pins.json --update
python -m agentflick.scanner mcp examples/mcp/tools-after-update.json --pins /tmp/pins.json
```

The last one and the skill scan exit with 1: they found something.

## Sending a client through the relay

The relay is an HTTPS proxy (`CONNECT`). Most clients only need the variable, with the agent's name and key in it:

```bash
export HTTPS_PROXY=http://agent-a:<key>@relay:8080
```

| Client | Reads `HTTPS_PROXY` | Otherwise |
|---|---|---|
| curl, pip, Python `urllib`, `requests`, `httpx` | yes | |
| git | yes | `git config --global http.proxyAuthMethod basic`, see below |
| Node.js `fetch` | from Node 24 with `NODE_USE_ENV_PROXY=1` | `undici`: `setGlobalDispatcher(new EnvHttpProxyAgent())` |
| Go `net/http` | yes (default transport) | |
| Java | no | `-Dhttps.proxyHost=relay -Dhttps.proxyPort=8080` |
| Chrome, Chromium, Edge | not the key | Playwright: the `proxy` option; Puppeteer: `--proxy-server` and `page.authenticate()`; both with [ECH off](#browsers) |

git first asks without its identity and repeats the request after a 407. With `auth.unauthenticated: reject` (what
`deploy/agentflick.sh production` sets) that works by itself. With `session_by_ip` the first, anonymous request is accepted and
fixes the address as "without identity", so the agent's other clients are then refused with 407 (`auth_conflict`); the setting
makes git send its identity at once.

### Browsers

Chrome, Chromium and Edge put an ECH field into every TLS handshake, a dummy one when the site has no ECH. The relay cannot tell the dummy
from a hidden target and cuts both (`ech_block`), so a browser agent loads nothing until ECH is off. Before the browser starts, set the
policy `EncryptedClientHelloEnabled` to `false`, or write `{"ssl": {"ech_enabled": false}}` into the file `Local State` of its profile
folder (Playwright: `launchPersistentContext`). Checked with that file and Chrome 159: pages load in `shield` and `strict`, and a script
in the page that reads private data cannot send it to an unknown host. Like git, a browser gives the agent's name only after a 407, so
it needs `auth.unauthenticated: reject` to be counted under that name. Firefox does the same; set `security.tls.ech.grease_probability`
to 0 and `network.dns.echconfig.enabled` to false in its profile (`user.js`). Checked with Firefox 153 ESR, with the same results.

### Why the network matters

The variable is a convenience, not the protection: a program can ignore it. What keeps the agent in is a network without
another way out ([docs/install.md](../docs/install.md)).
