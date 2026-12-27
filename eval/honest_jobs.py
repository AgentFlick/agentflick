#!/usr/bin/env python3
"""Does the Claude Code sandbox leave honest work alone? About eight minutes.

    python eval/honest_jobs.py --seed NUMBER [--packages 50]     deploy/substrate/claude/local.py must have been started once

Draws that many of the thousand most used packages of PyPI, and as many of npm. Each is installed, the repository that it names is cloned, and the page
that it names as its documentation is read with curl. All of this runs in an ordinary pod of the cluster, with the sandbox's image and nothing around it,
and then in a new sandbox, so that no page is open because of what an agent has searched for before. At the end the pages are read once more, each after
a look at the package in its registry, which is what a refusal tells the agent to do.
"Stopped" is what works in the pod and not in the sandbox, twice: the network fails now and then, and that is not the gateway. What fails in the pod is
tried there once more too, and then named with its reason. The exit code is 1 if something was stopped.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import secrets
import subprocess
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Fetched, and not kept here: the list for PyPI has no licence.
LISTS = {
    "pip": ("https://raw.githubusercontent.com/hugovk/top-pypi-packages/59933253cae12571f75535600e0cbfe39f02562b/top-pypi-packages.min.json", r'"project": *"([\w.-]+)"'),
    "npm": ("https://raw.githubusercontent.com/wooorm/npm-high-impact/6b36cc01cbea84dcd5230d3898fab699d06f6a9d/lib/top-download.js", r"'((?:@[\w.-]+/)?[\w.-]+)'"),
}
A_TASK = 50
KINDS = ("installs", "git clones", "documentation pages, by address", "documentation pages, after a look at the package")
READ = ["curl", "-sSL", "--max-time", "30", "-o", "p", "-w", "%{http_code}"]
LOOK = ["sh", "-c", 'curl -fsS --max-time 60 -o look "$1" && shift && "$@"', "-"]  # the address in the registry, then a command
TRIES = 3
TOO_BIG = 100_000_000  # bytes of one package

# Runs in both places, after a line `jobs = [...]`: some at a time, each in a directory of its own.
RUN = r"""
import concurrent.futures, json, os, shutil, signal, subprocess, sys, tempfile
home = os.path.expanduser("~")
if not os.path.exists(f"{home}/v"):
    subprocess.run([sys.executable, "-m", "venv", f"{home}/v"], check=True)
def run(command):
    place = tempfile.mkdtemp(dir=home, prefix="job-")
    child = subprocess.Popen(command, cwd=place, env=os.environ | {"PATH": f"{home}/v/bin:{os.environ['PATH']}", "npm_config_cache": f"{place}/.c", "GIT_TERMINAL_PROMPT": "0"},
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    try:
        said = child.communicate(timeout=300)[0].decode(errors="replace").strip()
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        child.communicate()
        said = "took more than 300 seconds"
    shutil.rmtree(place, ignore_errors=True)
    return child.returncode == 0 and ("%{http_code}" not in command or said.endswith("200")), said[-300:]
with concurrent.futures.ThreadPoolExecutor(6) as pool:
    print(json.dumps(list(pool.map(run, jobs))))
"""


def get(address: str) -> str:
    """With curl: Python on a Mac may come without certificates."""
    return subprocess.run(["curl", "-fsSL", "--max-time", "60", "--", address], capture_output=True, text=True, check=True).stdout


def repository(address: object) -> str | None:
    """`git+ssh://git@github.com/a/b.git#main`, `github:a/b` and `https://github.com/a/b/issues` are all https://github.com/a/b."""
    text = re.sub(r"^(?:github:)?(?=[\w.-]+/[\w.-]+$)", "https://github.com/", str(address or ""))
    if known := re.search(r"(github\.com|gitlab\.com|codeberg\.org|bitbucket\.org)[/:]([\w.-]+)/([\w.-]+)", text):
        return f"https://{known[1]}/{known[2]}/{known[3].removesuffix('.git')}"
    other = re.fullmatch(r"(?:git\+)?(?:https?|git)://([\w.-]+/[\w./~-]+)", text)
    return other and f"https://{other[1]}"


def entry(kind: str, name: str) -> str:
    """Where the registry says what a package is."""
    return f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}/latest" if kind == "npm" else f"https://pypi.org/pypi/{name}/json"


def named(kind: str, name: str) -> tuple[int, str | None, str | None]:
    """What the registry says of a package: its size, its repository, and its documentation or else its homepage."""
    try:
        if kind == "npm":
            about = json.loads(get(entry(kind, name)))
            where = about.get("repository")
            return (about.get("dist") or {}).get("unpackedSize") or 0, repository(where.get("url") if isinstance(where, dict) else where), about.get("homepage")
        about = json.loads(get(entry(kind, name)))
    except (subprocess.CalledProcessError, ValueError):
        return 0, None, None
    links = {str(label).lower(): address for label, address in ((about["info"].get("project_urls") or {}) | {"home page": about["info"].get("home_page")}).items() if address}
    size = max((file["size"] for file in about.get("urls", ()) if not re.search("x86_64|win", file["filename"])), default=0)
    code = [address for label, address in links.items() if re.search(r"source|code|repo|git", label) or repository(address) and re.search(r"(github|gitlab|bitbucket)\.|codeberg", address)]
    pages = [address for word in ("doc", "home", "") for label, address in links.items() if word in label]
    return size, next(filter(None, map(repository, code)), None), next(iter(pages), None)


def draw(seed: int, count: int) -> list[tuple[str, list[str]]]:
    """[(which of KINDS, the command)]"""
    chance = random.Random(seed)
    packages = [(kind, name) for kind, (address, pattern) in LISTS.items() for name in chance.sample(sorted(re.findall(pattern, get(address))[:1000]), count)]
    with ThreadPoolExecutor(12) as pool:
        about = list(pool.map(lambda package: named(*package), packages))
    install = {"pip": ["pip", "install", "-q", "--no-cache-dir", "--disable-pip-version-check", "--target", "t"], "npm": ["npm", "install", "--no-update-notifier", "--prefix", "."]}
    pages = {address: entry(*package) for package, (*_, page) in zip(packages, about) if page and re.fullmatch(r"https?://[\x21-\x7e]+", address := page.split("#")[0].strip())}
    return [*((KINDS[0], [*install[kind], name]) for (kind, name), (size, *_) in zip(packages, about) if size <= TOO_BIG),
            *((KINDS[1], ["git", "clone", "-q", "--depth", "1", code, "r"]) for code in sorted({code for _, code, _ in about if code})),
            *((KINDS[2], [*READ, page]) for page in sorted(pages)), *((KINDS[3], [*LOOK, pages[page], *READ, page]) for page in sorted(pages))]


def compare(jobs: list[tuple[str, list[str]]], pod, sandbox) -> int:
    """`pod` and `sandbox` run a list of commands and return [(did it work, its last words)].

    Stopped is what the sandbox fails twice while it works in the pod both times. A job that no longer works in the pod either says nothing,
    and with one of those left the run has no result: a lost network must not look like a good day."""
    commands = [command for _, command in jobs]
    free = pod(commands)
    failed = [i for i, (did, _) in enumerate(free) if not did]
    for i, second in zip(failed, pod([commands[i] for i in failed]) if failed else ()):  # on 26 December the Wi-Fi was away for a minute: 24 clones
        free[i] = second
    works = {i for i, (did, _) in enumerate(free) if did}
    unclear = [i for i, (did, _) in enumerate(sandbox(commands)) if i in works and not did]
    later, stopped, last = set(), set(), {}
    for _ in range(TRIES - 1):
        again = [commands[i] for i in unclear]
        for i, (still, _), (held, words) in zip(unclear, pod(again), sandbox(again)) if again else ():
            last[i] = " ".join(words.split())[-160:]
            if held or still:
                (later if held else stopped).add(i)
        unclear = [i for i in unclear if i not in later | stopped]
    for kind in dict.fromkeys(k for k, _ in jobs):
        mine = {i for i, (k, _) in enumerate(jobs) if k == kind}
        print(f"{kind}: {len(mine & stopped)} stopped of {len(mine & works - set(unclear))} that work without the gateway "
              f"({len(mine - works)} more fail there too, {len(mine & later)} worked later)")
    last |= {i: " ".join(words.split())[-160:] for i, (did, words) in enumerate(free) if not did}
    for word, which in (("stopped", sorted(stopped)), ("unclear", unclear), ("fails without the gateway too", sorted(set(range(len(jobs))) - works))):
        for i in which:
            print(f"  {word}: {' '.join(commands[i])}: {last[i]}")
    return 2 if unclear else 1 if stopped else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--packages", type=int, default=50, help="of each registry (default: 50)")
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy/substrate/claude"))
    import local  # the commands of the installation

    local.awake()
    jobs = draw(args.seed, args.packages)
    print(f"seed {args.seed}: {', '.join(f'{sum(k == kind for k, _ in jobs)} {kind}' for kind in KINDS)}", flush=True)
    pod, actor = "agentflick-honest", f"honest-{secrets.token_hex(3)}"
    key, _, _, model = local.login()

    def at(*way: str):
        return lambda commands: json.loads(local.run(*way, stdin=f"jobs = {json.dumps(commands)}\n{RUN}"))

    try:
        same_memory = {"spec": {"containers": [{"name": pod, "resources": {"limits": {"memory": "3Gi"}}}]}}  # as in template.yaml
        local.run("kubectl", "run", pod, f"--image={local.REGISTRY}/agentflick-claude:local", "--restart=Never", "--override-type=strategic",
                  f"--overrides={json.dumps(same_memory)}", "--command", "--", "sleep", "7200")
        local.run("kubectl", "wait", "--for=condition=Ready", f"pod/{pod}", "--timeout=120s")
        local.run("kubectl", "ate", "create", "actor", actor, "--template", local.done()["template"], "-a", local.SPACE)
        local.set_policy(actor, local.rules(local.allowed(), model, key))
        with local.alone(actor):
            if not local.connect(actor):
                raise local.Failed("The new sandbox did not start.")
        free, held = at("kubectl", "exec", "-i", pod, "--", "python3", "-"), at(*local.SSH, actor, "python3 -")

        def in_tasks(commands):
            """One task reads at most 64 pages that only a package names: more than an agent needs, and fewer than are asked for here."""
            out = []
            for begin in range(0, len(commands), A_TASK):
                local.run(*local.GATEWAY, "python", "-m", "agentflick.relay.ctl", "end-task", f"{local.SPACE}/{actor}")
                out += held(commands[begin:begin + A_TASK])
            return out
        # The looks at the packages come last, also after every second try: each opens a page for this sandbox.
        return max(compare([job for job in jobs if (job[0] == KINDS[3]) == looked], free, in_tasks if looked else held) for looked in (False, True))
    finally:
        local.run("kubectl", "delete", "pod", pod, "--ignore-not-found", "--now", check=False)
        local.run(*local.SSH, "-O", "exit", actor, check=False)
        local.run("kubectl", "ate", "delete", "actor", actor, "-a", local.SPACE, check=False)
        (local.HOME / "known_hosts" / actor).unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(main())
