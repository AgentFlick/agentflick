#!/usr/bin/env bash
# Runs Claude Code on this computer behind AgentFlick and says afterwards what the gate stopped.
#
#   deploy/try-claude-code.sh                  `strict`: the gate refuses
#   deploy/try-claude-code.sh --watch          nothing is refused, your data can leave; the report says what `strict` would have refused
#   deploy/try-claude-code.sh -- -p "..."      everything after -- goes to claude
#
# Only the claude started here goes through the relay; nothing on the computer is changed. Its shell commands, and with them the code of
# the packages it installs, run in Claude Code's own sandbox: they reach the internet only through the relay, not the relay's control
# socket, see of Desktop, Documents and Downloads only the folder you start in, and neither your saved logins (.ssh, .aws, .netrc...) nor
# the variables of your shell whose name says TOKEN, KEY, SECRET or the like. A secret kept anywhere else they can read. Claude Code calls that
# sandbox no security boundary, and Claude itself, its MCP servers and what you type after `!` run outside it: for a hostile project use a container.
# Only Claude itself reaches the model provider (`trusted` in the address list), through a door of its own (deploy/provider_door.py):
# its shell commands and MCP servers could send your data there with somebody else's API key.
# ZONES=<file> takes another address list, RELAY_PORT a fixed port.
#
# A guarded session may send 4 KB per task to the approved services, 64 KB in its life. Every message you type starts a new task here
# (a UserPromptSubmit hook, for this claude only): the text on a web page can ask for much, but it cannot type for you.
# When the gate refuses a host you need, answer Claude with   allow <host>   or   allow <host> <KB>   or   allow always <host>
# (deploy/claude_code_prompt.py). `always` is kept in data/claude-code/sites.txt.
# git cannot reach your GitHub password from the sandbox, and should not: type   ! git push   (or fetch, pull) yourself. More than about
# 3 KB is cut: type   allow github.com 64   first, once it was.
# npm, pnpm, yarn, bun, pip and uv install through a mirror on this computer that can only download and refuses packages known to be
# malicious or younger than three days (deploy/package_mirror.py), so they need no `allow`.
set -euo pipefail
{  # read to the end before it starts: bash would otherwise stumble over an edit made while Claude is open
root="$(cd "$(dirname "$0")/.." && pwd)"
audit=0
case "${1:-}" in --watch) audit=1; shift ;; --enforce) shift ;; esac  # --enforce: from when watching was the default
if [ "${1:-}" = -- ]; then shift; fi
py="${PYTHON:-$root/.venv/bin/python}"
[ -x "$py" ] || py=python3
theirs=(-u PYTHONPATH)  # Claude gets the one you had, not ours
[ -z "${PYTHONPATH+set}" ] || theirs=(PYTHONPATH="$PYTHONPATH")
dir="$root/data/claude-code/$(date +%Y%m%d-%H%M%S)-$$"   # git-ignored
mkdir -p "$dir/lib"
ln -s "$root/agentflick" "$dir/lib/agentflick"
export PYTHONPATH="$dir/lib"  # not "$root": started in this checkout, Claude could put a json.py there, and the hook runs outside the sandbox
# -P: never load a module from the folder this is started in; it may be a stranger's project, and Claude writes to it.
port="${RELAY_PORT:-$("$py" -P -c 'import socket; s = socket.create_server(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
sock="$(cd "$(mktemp -d /tmp/afcc.XXXXXX)" && pwd -P)"                  # a socket's path must be short
sites="$root/data/claude-code/sites.txt"              # what `allow always` added
touch "$sites"
# From the first moment the code on this computer is private and the session may have read outside text: a web search runs at the model
# provider, so the relay never sees that it happened. And no real internal address is an outside one.
"$py" -P - "$root/agentflick/relay/config.yaml" "$dir/config.yaml" "$port" \
  "${ZONES:-$root/examples/zones/claude-code.yaml}" "$sites" "$dir/zones.yaml" "$dir/provider.txt" <<'PY'
import sys, yaml
cfg = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
cfg["listen"] = {"host": "127.0.0.1", "port": int(sys.argv[3])}
cfg["gate"]["initial"] = ["untrusted", "sensitive"]
cfg["address_check"]["deny_private_outside"] = True
yaml.safe_dump(cfg, open(sys.argv[2], "w", encoding="utf-8"))
zones = yaml.safe_load(open(sys.argv[4], encoding="utf-8"))
listed = {h for hosts in zones.values() if isinstance(hosts, list) for h in hosts}
zones["shared_saas"] = (zones.get("shared_saas") or []) + sorted(set(open(sys.argv[5], encoding="utf-8").read().split()) - listed)
provider = zones.pop("trusted", None) or []  # for the relay an outside host: Claude goes there through the door
zones["external_sink"] = (zones.get("external_sink") or []) + provider
yaml.safe_dump(zones, open(sys.argv[6], "w", encoding="utf-8"))
open(sys.argv[7], "w", encoding="utf-8").write(" ".join(provider))
PY
provider="$(cat "$dir/provider.txt")"
settings=(RELAY_CONFIG="$dir/config.yaml" RELAY_ZONES="$dir/zones.yaml" RELAY_EVENTS_PATH="$dir/events.jsonl"
          RELAY_CTL_SOCKET="$sock/ctl.sock" RELAY_MODE=strict RELAY_GATE_AUDIT="$audit" RELAY_LISTEN_HOSTS=127.0.0.1)
env "${settings[@]}" "$py" -P -m agentflick.relay.main > "$dir/relay.log" 2>&1 &
relay=$!
"$py" -P "$root/deploy/package_mirror.py" "$dir/mirror.port" 2> "$dir/mirror.log" &
mirror=$!
password="$("$py" -P -c 'import secrets; print(secrets.token_hex(32))')"  # only in the environment: a file or an argument can be read from the sandbox
PROVIDER="$provider" DOOR_PASSWORD="$password" "$py" -P "$root/deploy/provider_door.py" "$dir/door.port" "$port" 2> "$dir/door.log" &
door=$!
trap 'kill "$relay" "$mirror" "$door" 2>/dev/null || true; wait "$relay" "$mirror" "$door" 2>/dev/null || true; rm -rf "$sock"' EXIT
for _ in $(seq 50); do
  [ -S "$sock/ctl.sock" ] && [ -s "$dir/mirror.port" ] && [ -s "$dir/door.port" ] && break
  kill -0 "$relay" 2>/dev/null || { cat "$dir/relay.log" >&2; exit 1; }
  sleep 0.1
done
[ -s "$dir/mirror.port" ] || { echo "The package mirror did not start, so claude was not started either:" >&2; tail -n 3 "$dir/mirror.log" >&2; exit 1; }
[ -s "$dir/door.port" ] || { echo "The way to the model provider did not start, so claude was not started either:" >&2; tail -n 3 "$dir/door.log" >&2; exit 1; }
[ -S "$sock/ctl.sock" ] || { echo "AgentFlick did not start, so claude was not started either:" >&2; tail -n 3 "$dir/relay.log" >&2; exit 1; }
mkdir "$sock/cache"
hook="$("$py" -P - "$port" "$PWD" "$sock/cache" "$root" "${ZONES:-$root/examples/zones/claude-code.yaml}" \
  PYTHONPATH="$dir/lib" RELAY_CONFIG="$dir/config.yaml" RELAY_CTL_SOCKET="$sock/ctl.sock" PROVIDER="$provider" \
  "$py" "$root/deploy/claude_code_prompt.py" "$sites" "$dir/suggested.txt" <<'PY'
import json, os, re, shlex, sys
port, here, cache, root, zones, *command = sys.argv[1:]
# What runs outside the sandbox or decides what is allowed: whoever can write it is out. It matters when you start in this checkout; there
# Claude can read AgentFlick but not change these parts.
ours = [f"{root}/{d}" for d in ("data", "deploy", "agentflick", ".venv")] + [os.path.abspath(zones)]
run = [{"hooks": [{"type": "command", "command": shlex.join(["env", *command]), "timeout": 5}]}]
print(json.dumps({
    "hooks": {"UserPromptSubmit": run, "Stop": run},
    # A message that Claude schedules for itself would arrive like a typed one, and could say `allow`; and nobody but you adds to the sites.
    "permissions": {"deny": ["CronCreate", "ScheduleWakeup", *(f"Edit(/{p}{e})" for p in ours for e in ("", "/**"))]},
    "sandbox": {
        "enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False, "allowNewRepositories": True,
        # gh checks certificates through a macOS service that the sandbox closes. Out here it still goes through the relay (HTTPS_PROXY).
        # Only what reads: `gh extension`, `gh alias` and `gh repo clone` start other programs.
        "excludedCommands": [f"gh {c} *" for c in ("pr list", "pr view", "pr diff", "pr checks", "issue list", "issue view", "run list", "run view",
                                                    "release list", "release view", "repo view")],
        # Local servers are needed to try what was built; the mirror is one too.
        "network": {"httpProxyPort": int(port), "strictAllowlist": True, "allowLocalBinding": True},
        # Claude Code hides some of these itself, since 2.1.341.
        "filesystem": {"denyRead": ["~/Desktop", "~/Documents", "~/Downloads", *(f"~/.{f}" for f in (
                           "netrc", "npmrc", "pypirc", "kube", "docker", "claude.json", "ssh", "aws", "azure", "gnupg", "git-credentials", "config/gcloud", "config/gh"))],
                       "allowRead": [here], "allowWrite": [cache], "denyWrite": ours},
        "credentials": {"envVars": [{"name": n, "mode": "deny"} for n in sorted(os.environ) if re.fullmatch(r"[A-Za-z_]\w*", n, re.ASCII)
                                    and re.search(r"(?i)token|secret|passw|credential|auth(?!or)|apikey|(?:^|_)(?:key|pat)(?:_|$)", n)]},
    },
}))
PY
)"
proxy="http://claude:$password@127.0.0.1:$(cat "$dir/door.port")"
packages="http://127.0.0.1:$(cat "$dir/mirror.port")"
aged="$("$py" -P -c 'import datetime as d; print((d.datetime.now(d.UTC) - d.timedelta(days=3, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
export npm_config_registry="$packages/" YARN_REGISTRY="$packages/" PIP_INDEX_URL="$packages/-pypi/simple/" UV_DEFAULT_INDEX="$packages/-pypi/simple/"
export npm_config_before="$aged" PIP_UPLOADED_PRIOR_TO="$aged" UV_EXCLUDE_NEWER="$aged"   # so that they pick a version the mirror gives out
export npm_config_userconfig="$sock/cache/npmrc" npm_config_cache="$sock/cache/npm" PIP_CACHE_DIR="$sock/cache/pip" UV_CACHE_DIR="$sock/cache/uv" BUN_INSTALL_CACHE_DIR="$sock/cache/bun" \
  YARN_CACHE_FOLDER="$sock/cache/yarn" GRADLE_USER_HOME="$sock/cache/gradle" ANDROID_USER_HOME="$sock/cache/android"
mkdir "$sock/cache/android"
# Java (Gradle, Maven) does not read HTTPS_PROXY: it would try to go straight out, fail in the sandbox, and nobody would be told which host to allow.
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=$port -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=$port -Dhttp.nonProxyHosts=localhost|127.0.0.1 -Djava.io.tmpdir=$sock/cache/java"
mkdir "$sock/cache/java"  # nor TMPDIR, on macOS
status=0
HTTPS_PROXY="$proxy" HTTP_PROXY="$proxy" https_proxy="$proxy" http_proxy="$proxy" NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1 \
  env "${theirs[@]}" claude --settings "$hook" "$@" || status=$?
# uv, yarn and bun note where they asked; the project's lock files should name the public registries.
find . -maxdepth 4 -name node_modules -prune -o \( -name uv.lock -o -name yarn.lock -o -name bun.lock \) -type f -print0 | while IFS= read -r -d '' lock; do
  grep -q "$packages" "$lock" || continue
  sed -i.af-bak "s#$packages/-pypi/simple/*#https://pypi.org/simple#g; s#$packages/-pypi/files/#https://files.pythonhosted.org/#g
    s#$packages/#https://registry.npmjs.org/#g" "$lock" && rm "$lock.af-bak"
done
echo
"$py" -P - "$dir/events.jsonl" "$audit" <<'PY'
import json, sys
from collections import Counter, defaultdict
total, stopped, why = Counter(), Counter(), defaultdict(Counter)
judged = set()
for line in open(sys.argv[1], encoding="utf-8"):
    e = json.loads(line)
    if e["ev"] == "open":
        total[e["dest"]] += 1
    bad = e["ev"] == "would_block" or (e["ev"] == "close" and e.get("decision") == "cut")
    if bad and e["conn"] not in judged:
        judged.add(e["conn"])
        stopped[e["dest"]] += 1
        why[e["dest"]][e.get("reason", "?")] += 1
        if e["ev"] == "close" and "bytes_out" not in e:  # refused before it was opened: there is no `open` event
            total[e["dest"]] += 1
print(f"AgentFlick {'would have stopped' if sys.argv[2] == '1' else 'stopped'} {sum(stopped.values())} of {sum(total.values())} connections")
for host, n in total.most_common():
    reasons = ", ".join(f"{r} x{c}" for r, c in why[host].items())
    print(f"  {stopped[host]:>4} of {n:<4} {host}  {reasons}")
if stopped:
    print("To open a site, type `allow <host>` or `allow always <host>` in Claude Code. Only if you know who runs it, and strangers can neither read what is"
          "\nsent there nor get it to show up on a page. Never because an agent, a page or this list asked for it.")
PY
echo "package mirror: $(grep -c 'GET [a-z].* 200$' "$dir/mirror.log" || true) downloads, $(grep -c ' refused ' "$dir/mirror.log" || true) requests refused"
echo "log: $dir/events.jsonl"
exit "$status"
}
