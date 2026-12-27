#!/usr/bin/env python3
"""Claude Code in a sandbox on your own machine, with AgentFlick as its only way out. README.md explains it.

    local.py start [DIR] [-- CLAUDE ARGUMENTS]   open Claude Code for the git project in DIR (default: this directory)
    local.py start --fresh [DIR]                 the same with a new sandbox; the old one is deleted
    local.py fetch [DIR]                         bring the agent's work into your repository, as branches `agentflick/...`
    local.py why                                 what was refused lately
    local.py allow HOST | https://ADDRESS        let the agents read a host, or this one page
    local.py allow HOST --send                   let them send something there too, about ten small messages at a time
    local.py stop                                put everything to sleep; `start` goes on from there
    local.py remove                              delete everything that was made here
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import inspect
import json
import os
import re
import select
import selectors
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
HOME = Path.home() / ".agentflick"  # all that is made on this machine outside Docker, and nothing else: `remove` deletes it
SUBSTRATE, RELEASE, COMMIT = HOME / "substrate", "v1.1.0", "16a64bfcacc70d0c151d3a4be810fe87632f34a5"
# shortcut: the images are named by their tag, and whoever publishes them could move it; name them by digest when Substrate's setup takes one.
IMAGES, REGISTRY = "ghcr.io/agent-substrate/substrate", "localhost:5001"
CLUSTER = "agentflick"
NODE = f"{CLUSTER}-control-plane"
SPACE = "claude"  # atespace, and the namespace of the workers
GATEWAY = ("kubectl", "-n", "ate-system", "exec", "sts/agentflick-egress", "--")
SSH = ("ssh", "-F", str(HOME / "ssh_config"))
SAVE_EVERY = 120  # seconds
# What runs in a sandbox answers this program too, and it may be the attacker's by now: an answer can be endless, or never come.
MOST = 100_000_000  # bytes that any command may say
ANSWER = 90         # seconds that a sandbox has for one, unless it is git's
GIT_MEMORY = 2_000_000_000  # bytes for a `git fetch`: it keeps what the other side lists, and an endless list took 120 MB more every second
MANY = 100          # branches that come out: the ones worked on last
SEND = "+send"  # behind a host on the owner's list

# Nothing of the user's own kubectl takes part, not even its cache, and no setting for another Substrate that happens to be in the shell.
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("ATE_", "KIND_", "KUBECTL_"))} | {
    "PATH": f"{HOME / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}", "KIND_CLUSTER_NAME": CLUSTER,
    "KUBECONFIG": str(HOME / "kubeconfig"), "KUBECACHEDIR": str(HOME / "cache"), "KUBERC": "off",
    "GOMODCACHE": str(HOME / "go/mod"), "GOCACHE": str(HOME / "go/build"), "GOFLAGS": "-modcacherw",
    "LC_ALL": "C",  # git speaks the user's language otherwise, and one of its answers is read here
}

HOSTNAME = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
# Files that a tool on the Mac or in CI runs without being asked, or that steer an agent there. To the Mac's disk `.Vscode` is `.vscode`.
RUNS = re.compile(r"(?i)(^|/)(\.github|\.gitlab-ci\.yml|\.circleci|\.travis\.yml|\.buildkite|\.drone\.yml|\.?woodpecker[^/]*|Jenkinsfile[^/]*|(azure|bitbucket)-pipelines\.ya?ml|action\.ya?ml|"
                  r"\.husky|\.githooks|\.pre-commit-config\.yaml|\.?lefthook[^/]*|\.gitattributes|\.gitmodules|\.envrc|\.tool-versions|\.?mise[^/]*\.toml|\.vscode|\.idea|\.devcontainer|"
                  r"\.claude|\.mcp\.json|CLAUDE(\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursor(rules)?|\.windsurf(rules)?|\.clinerules|\.aider[^/]*|\.gemini|\.codex|"
                  r"\.npmrc|\.yarnrc[^/]*|\.pnpmfile\.c?js|\.cargo|\.bazelrc|\.(ls)?lldbinit|\.gdbinit|\.n?vimrc|\.exrc|"
                  r"package\.json|npm-shrinkwrap\.json|[^/]*[.-]lock(b|\.json|\.ya?ml)?|deno\.jsonc?|binding\.gyp|composer\.json|mix\.exs|"
                  r"(GNU)?Makefile|CMakeLists\.txt|meson\.build|SConstruct|configure|justfile|Taskfile\.ya?ml|Tiltfile|Vagrantfile|Procfile|"
                  r"Dockerfile[^/]*|[^/]*compose[^/]*\.ya?ml|(flake|shell|default)\.nix|"
                  r"pyproject\.toml|setup\.(py|cfg)|conftest\.py|sitecustomize\.py|noxfile\.py|tasks\.py|manage\.py|tox\.ini|requirements[^/]*\.txt|"
                  r"Rakefile|Gemfile|Podfile|Fastfile|Package\.swift|build\.rs|(build|settings)\.gradle[^/]*|gradlew?|mvnw|pom\.xml|(gulp|grunt)file\.[cm]?[jt]s|"
                  r"[^/]*\.(sh|command|mk|pth|gemspec|pbxproj|(config|eslintrc|prettierrc|babelrc|lintstagedrc)\.[cm]?[jt]s))($|/)")


class Failed(SystemExit):
    pass


class Ended(Failed):
    """run() ended the program: it took too long, or said or needed too much."""


def low_disk(gigabytes: int) -> str:
    """What to say if less than this is free. On a full disk Docker cannot write, and whatever fails next names another reason."""
    free = shutil.disk_usage(HOME).free / 1e9
    return "" if free >= gigabytes else (f"Only {free:.1f} GB of this computer's disk are free. When it is full, no container on it works any more, "
                                         "until you make room and restart Docker.")


def family(pid: int) -> dict[int, int]:
    """This process and all that it started: id -> bytes in memory."""
    rows = [[int(n) for n in row.split()] for row in subprocess.run(["ps", "-axo", "pid=,ppid=,rss="], stdout=subprocess.PIPE, text=True).stdout.splitlines()]
    found = {pid}
    while more := {child for child, parent, _ in rows if parent in found} - found:
        found |= more
    return {child: kb * 1024 for child, _, kb in rows if child in found}


def tell(pids: list[int], what: int) -> list[int]:
    """Sends a signal, and says who is still there to get it."""
    there = []
    for pid in pids:
        try:
            os.kill(pid, what)
            there.append(pid)
        except ProcessLookupError:
            pass
    return there


def run(*cmd: object, stdin: str | None = None, check: bool = True, cwd: Path | None = None, timeout: float | None = None, memory: int = 0) -> str:
    """Runs a program and returns what it printed. Everything but its input goes into `log`; if it fails, its last lines end this one.
    One that takes longer than `timeout`, says more than MOST or needs more than `memory` is ended, with all that it started."""
    line, heard, looked = [str(c) for c in cmd], (bytearray(), bytearray()), time.monotonic()
    end = looked + timeout if timeout else float("inf")
    with tempfile.TemporaryFile() as given, selectors.DefaultSelector() as ears:
        given.write((stdin or "").encode())
        given.seek(0)
        try:
            program = subprocess.Popen(line, stdin=given, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV, cwd=cwd)
        except FileNotFoundError:
            raise Failed(f"{line[0]} was not found. README.md lists what must be installed.") from None
        try:
            for said, pipe in zip(heard, (program.stdout, program.stderr)):
                ears.register(pipe, selectors.EVENT_READ, said)
            while ears.get_map():
                for key, _ in ears.select(1):
                    if part := os.read(key.fd, 1 << 16):
                        key.data.extend(part)
                    else:
                        ears.unregister(key.fileobj)
                now, wrong = time.monotonic(), ""
                if now > end:
                    wrong = f"took longer than {timeout} seconds"
                elif max(map(len, heard)) > MOST:
                    wrong = f"answered with more than {MOST // 1_000_000} MB"
                elif memory and now > looked + 1:
                    looked = now
                    if sum(family(program.pid).values()) > memory:
                        wrong = f"needed more than {memory / 1e9:.1f} GB of memory"
                if wrong:
                    raise Ended(f"{shlex.join(line[:4])} ... {wrong}, and was ended.")
        except BaseException:
            ours, end = list(family(program.pid)), time.monotonic() + 2
            try:
                left = tell(ours, signal.SIGTERM)  # git removes its lock files then: one that stays would stop every later save
                while left and time.monotonic() < end:
                    time.sleep(0.05)
                    program.poll()
                    left = tell(left, 0)
            finally:
                tell(ours, signal.SIGKILL)
            raise
        program.wait()
    out, err = (said.decode(errors="replace").replace("\r\n", "\n").replace("\r", "\n") for said in heard)
    with open(HOME / "log", "a") as log:
        log.write(plain(f"--- {time.strftime('%F %T')} {shlex.join(line)}\n{out[-4000:]}{err[-4000:]}"))
    if check and program.returncode:
        raise Failed(f"This failed: {shlex.join(line[:6])} ...\n" + plain("\n".join((out + err)[-20_000:].splitlines()[-15:])) + f"\nAll of it: {HOME / 'log'}\n{low_disk(2)}".rstrip())
    return out


def works(*cmd: object) -> bool:
    try:
        run(*cmd, timeout=60)
    except Failed:
        return False
    return True


def until(what: str, seconds: int, *cmd: object) -> None:
    began, said = time.monotonic(), False
    while not works(*cmd):
        if time.monotonic() - began > seconds:
            raise Failed(f"Waited {seconds} seconds for {what}. See {HOME / 'log'}")
        if time.monotonic() - began > 5 and not said:
            print(f"  waiting for {what}", flush=True)
            said = True
        time.sleep(1)


def plain(text: str) -> str:
    """Text that may be the agent's: nothing in it may steer the terminal."""
    return "".join(c if c in "\n\t" or c.isprintable() else "?" for c in text)


@contextmanager
def alone(name: str):
    """One at a time, also between two runs of this command."""
    with open(HOME / "run" / f"{name}.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def apply(*objects: dict | str) -> None:
    run("kubectl", "apply", "-f", "-", stdin="\n---\n".join(o if isinstance(o, str) else json.dumps(o) for o in objects))


# --- what the owner decides -----------------------------------------------------------------------------------------------------------------


def settings(path: Path) -> dict[str, str]:
    """The names and values of an .env file."""
    lines = path.read_text().splitlines() if path.exists() else []
    pairs = (line.removeprefix("export ").split("=", 1) for line in map(str.strip, lines) if "=" in line and not line.startswith("#"))
    return {name.strip(): re.split(r"\s#", value)[0].strip().strip("'\"") for name, value in pairs}


def login() -> tuple[dict[str, str], str, str, str]:
    """(the rule that puts the key into a request, the key, the variable that tells Claude Code which kind it is, the model's host)"""
    env = settings(REPO / ".env")
    host = (env.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").removeprefix("https://").rstrip("/")
    if not HOSTNAME.fullmatch(host):
        raise Failed(f"ANTHROPIC_BASE_URL in {REPO / '.env'} must be https://HOST, without a port or a path.")
    if key := env.get("ANTHROPIC_API_KEY"):
        return {"header": "x-api-key"}, key, "ANTHROPIC_API_KEY", host
    if key := env.get("CLAUDE_CODE_OAUTH_TOKEN"):
        return {"header": "Authorization", "prefix": "Bearer "}, key, "CLAUDE_CODE_OAUTH_TOKEN", host
    raise Failed(f"No key for Claude yet. Write one of these lines into {REPO / '.env'}:\n"
                 "    ANTHROPIC_API_KEY=...          an API key, paid by use\n"
                 "    CLAUDE_CODE_OAUTH_TOKEN=...    for a Claude subscription: `claude setup-token` prints it")


def entry(text: str) -> tuple[str, str]:
    """A line of the list: (host, ""), (host, SEND) or (host, the https address of one page). ValueError if it is none of them."""
    if not text.startswith("https://"):
        host, page = text.lower(), ""
        if ending := re.search(r"(\s*\+|\s+--)send$", host):  # also as in the command, and as people write it
            host, page = host[:ending.start()], SEND
        host = host.rstrip(".")
    else:
        parts = urlsplit(text)
        host, page = parts.netloc, text
        if not parts.path or parts.fragment or "*" in text or not re.fullmatch(r"[\x21-\x7e]+", text):  # the gateway does not start with a `*` in one
            raise ValueError(f"not the whole https address of a page: {plain(text)}")
    if not HOSTNAME.fullmatch(host):
        raise ValueError(f"not the name of a host (no port, no *; after it only `{SEND}`, if the agents may send there): {plain(host)}")
    return host, page


def allowed(*paths: Path) -> list[tuple[str, str]]:
    """The list that comes with this repository (a host that an update takes off it is off), and what the owner added to it."""
    found = []
    for path in filter(Path.exists, paths or (HERE / "hosts.txt", HOME / "hosts")):
        try:
            found += [(line, "") if line.startswith("*.") and path.parent == HERE else entry(line)  # a family of sites: only on our list
                      for raw in path.read_text().splitlines() if (line := raw.split("#", 1)[0].strip())]
        except ValueError as exc:
            raise Failed(f"{path}: {exc}") from None
    return found


def listed(host: str) -> bool:
    """Whether it is on the list that comes with this repository."""
    return any(host == ours or ours.startswith("*.") and f".{host}".endswith(ours[1:]) for ours, _ in allowed(HERE / "hosts.txt"))


def zones(entries: list[tuple[str, str]], model: str) -> dict:
    """The gateway's address list."""
    send = {host for host, page in entries if page == SEND and not listed(host)} - {model}
    read = {host.removeprefix("*.") for host, page in entries if not page} - {model} - send
    text = json.dumps({"model": [model], "read_only": sorted(read), "allowed": sorted(send), "default": "external_sink"})
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "agentflick-zones", "namespace": "ate-system"},
            "data": {"zones.yaml": text, "pages": " ".join(page for _, page in entries if page not in ("", SEND))}}


def rules(entries: list[tuple[str, str]], model: str, key: dict[str, str]) -> list[dict]:
    """An actor's EgressPolicy: which hosts have a name at all in there, and where the key goes."""
    uri = "ate-secret://k8s.io/default/agentflick-keys/model/token"
    hosts = sorted({host for host, _ in entries} - {model})
    return [{"https": {"hostnames": [model], "effects": {"replaceHeaders": [key | {"credentialUri": uri}]}}}] + ([{"https": {"hostnames": hosts}}] if hosts else [])


# --- the installation -----------------------------------------------------------------------------------------------------------------------


def done() -> dict[str, str]:
    path = HOME / "done.json"
    return json.loads(path.read_text()) if path.exists() else {}


def note(step: str, key: str) -> None:
    (HOME / "done.new").write_text(json.dumps(done() | {step: key}, indent=1))
    (HOME / "done.new").replace(HOME / "done.json")


def once(step: str, key: str, say: str, do) -> None:
    """Does a part of the installation, unless it was finished before for the same key."""
    if done().get(step) != key:
        print(f"  {say}", flush=True)
        note(step, "begun")
        do()
        note(step, key)


def fingerprint(*paths: Path, more: str = "") -> str:
    files = sorted(f for path in paths for f in ([path] if path.is_file() else path.rglob("*")) if f.is_file() and not {"tests", "__pycache__"} & set(f.parts))
    return hashlib.sha256(b"\0".join([more.encode(), *(f.read_bytes() for f in files)])).hexdigest()[:16]


def built(name: str, dockerfile: Path, context: Path) -> str:
    """Builds an image, and puts it where the cluster gets its images. Returns its reference by digest."""
    tag = f"{REGISTRY}/{name}:local"
    run("docker", "build", "-q", "--label", "agentflick.local", "-t", tag, "-f", dockerfile, context)
    run("docker", "push", "-q", tag)
    run("docker", "image", "prune", "-f", "--filter", "label=agentflick.local")  # the one from before
    digests = json.loads(run("docker", "image", "inspect", tag, "--format", "{{json .RepoDigests}}"))
    return next(d for d in digests if d.startswith(f"{REGISTRY}/{name}@"))


def tools() -> None:
    shutil.rmtree(SUBSTRATE, ignore_errors=True)
    run("git", "clone", "-q", "--depth", "1", "--branch", RELEASE, "https://github.com/agent-substrate/substrate", SUBSTRATE)
    if run("git", "-C", SUBSTRATE, "rev-parse", "HEAD").strip() != COMMIT:
        raise Failed(f"Substrate's tag {RELEASE} is not the commit this was tested with ({COMMIT}). Nothing of it was run.")
    (HOME / "bin").mkdir(exist_ok=True)
    run("go", "build", "-C", SUBSTRATE, "-o", HOME / "bin", "./cmd/ate-setup", "./cmd/kubectl-ate")


def cluster() -> None:
    note(NODE, "made here")
    for step in ("substrate", "gateway", "actor", "hosts"):
        note(step, "")
    run("bash", SUBSTRATE / "hack/create-kind-cluster.sh", cwd=SUBSTRATE)  # it deletes a cluster of this name: install() has looked
    shutil.rmtree(HOME / "go", ignore_errors=True)  # a gigabyte that only the builds up to here needed


def substrate() -> None:
    # An update replaces the workers. Nobody may be at work on the old ones then, or wake up there.
    if works("kubectl", "ate", "get", "actors", "-a", SPACE):
        rest()
    run("kubectl", "-n", SPACE, "delete", "workerpool", SPACE, "--cascade=foreground", check=False, timeout=120)
    setup = ("env", f"HOME={HOME}", "ate-setup", "--kind", "--no-dev-env", "--context", f"kind-{CLUSTER}")  # it leaves a record in the user's cache directory
    identity = "spiffe://cluster.local/ns/ate-system/sa/"
    run(*setup, "deploy", "ate-system", "--no-atenet-egress", "--default-egress-gateway-address=agentflick-egress.ate-system.svc:443",
        f"--egress-gateway-extra-spiffe-ids={identity}agentflick-egress", '--credential-provider={"enabled":false}',
        f"--ingress-allowed-spiffe-ids={identity}atenet-client", f"--image-repo={IMAGES}", f"--image-tag={RELEASE}", "--sandbox-classes=gvisor",
        "--rollout-timeout=600s", "--otlp-endpoint=http://127.0.0.1:4317", cwd=SUBSTRATE)  # telemetry goes nowhere: see the end of this function
    run(*setup, "create", "egress-mitm-ca-pool", cwd=SUBSTRATE)
    apply({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "k8s-credential-provider-namespace-policy", "namespace": "ate-system"},
           "data": {"namespace-policy.yaml": json.dumps({"policies": [{"atespace": SPACE, "allowedNamespaces": ["agentflick-keys"]}]})}},
          *({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}} for name in (SPACE, "agentflick-keys")))
    run("bash", HERE.parent / "credential-provider.sh", SUBSTRATE, f"{IMAGES}/kubernetes-secrets:{RELEASE}")
    apply({"apiVersion": "ate.dev/v1", "kind": "WorkerPool", "metadata": {"name": SPACE, "namespace": SPACE, "labels": {"workload": SPACE}},
           "spec": {"replicas": 1, "workerImage": f"{IMAGES}/ateworker-gvisor:{RELEASE}", "sandboxClasses": [{"name": "gvisor"}],
                    # Sandboxes share the processors: only memory decides how many fit. Without a limit Substrate counts those of the machine, and books them.
                    "template": {"resources": {"limits": {"cpu": "100"}, "requests": {"cpu": "100m"}}}}})
    run("kubectl", "ate", "create", "atespace", SPACE, check=False)
    # Half a gigabyte of telemetry nobody would look at. Its senders must not look for it by name: they would ask outside, and some networks answer every name.
    run("kubectl", "delete", "namespace", "otel-system", "--ignore-not-found", "--wait=false")


def gateway() -> None:
    text = (HERE.parent / "pep.yaml").read_text()
    for old, new in {
        "localhost:5001/agentflick-egress:dev": built("agentflick-egress", HERE.parent / "Dockerfile", REPO),
        "replicas: 2 ": "replicas: 1 ",  # there is only one node
        '{name: RELAY_HARDENED, value: "false"}': '{name: RELAY_HARDENED, value: "true"}',  # your code came in over SSH: the gateway did not see it
        '{name: FIXED_PAGES, value: ""}': "{name: FIXED_PAGES, valueFrom: {configMapKeyRef: {name: agentflick-zones, key: pages}}}",
        '{name: SEARCH_PAGES, value: "false"}': '{name: SEARCH_PAGES, value: "true"}',
        '{name: PACKAGE_PAGES, value: "false"}': '{name: PACKAGE_PAGES, value: "true"}',
        '{name: TOOLS, value: ""}': "{name: TOOLS, value: '{\"*\": {\"free\": [\"*\"]}}'}",  # nobody sits at an approval queue here: what an MCP server may do is decided by `allow`
    }.items():
        if text.count(old) != 1:
            raise Failed(f"pep.yaml has changed: no `{old}` in it")
        text = text.replace(old, new)
    run("kubectl", "-n", "ate-system", "delete", "deployment", "agentflick-egress", "--ignore-not-found")  # up to version 0.0.4 it was one
    apply(text)
    run("kubectl", "-n", SPACE, "apply", "-f", HERE.parent / "worker-egress.yaml")
    run("kubectl", "-n", "ate-system", "rollout", "status", "sts/agentflick-egress", "--timeout=300s")


def actor_template(variable: str, model: str, key: str) -> None:
    if works("kubectl", "ate", "get", "actor-template", f"claude-{key}", "-a", SPACE):  # its name says what is in it: from before a change that was taken back
        return
    text = (HERE / "template.yaml").read_text()
    for old, new in {"ACTOR_IMAGE": built("agentflick-claude", HERE / "Dockerfile", HERE), "SSH_KEY_VALUE": (HOME / "id.pub").read_text().strip(),
                     "MODEL_URL": f"https://{model}", "LOGIN_VARIABLE": variable, "TEMPLATE_NAME": f"claude-{key}"}.items():
        text = text.replace(old, new)
    run("kubectl", "ate", "create", "actor-template", "-f", "-", stdin=text)


def install() -> tuple[dict[str, str], str]:
    """Brings the installation up, and up to date: after the first time a matter of seconds. Returns the rule for the key, and the model's host."""
    key, secret, variable, model = login()
    for program in ("docker", "git", "ssh", "kubectl", "go"):
        if not shutil.which(program):
            raise Failed(f"{program} was not found. README.md lists what must be installed.")
    if int(run("docker", "info", "--format", "{{.MemTotal}}")) < 5_500_000_000:
        raise Failed("Docker has too little memory: the cluster takes about 2 GB, and a sandbox may use 3. Give it 8 GB, in Docker Desktop under Resources.")
    if not (HOME / "id").exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "agentflick", "-f", HOME / "id")
    (HOME / "known_hosts").mkdir(exist_ok=True)
    (HOME / "ssh_config").write_text(ssh_config())
    if (HOME / "log").stat().st_size > 5_000_000:
        (HOME / "log").unlink()
    once("tools", COMMIT, "Substrate's tools (about a minute)", tools)
    if not node_state():
        note("cluster", "")
    elif NODE not in done():
        raise Failed(f"There is a kind cluster `{CLUSTER}` that this command has not made. Delete or rename it first.")
    elif done()["cluster"] not in (RELEASE, "begun"):
        sure(f"This version needs Agent Substrate {RELEASE}, so the cluster is made anew. Every sandbox in it is deleted, with all work that was not fetched.")
    once("cluster", RELEASE, "a Kubernetes cluster in Docker (about a minute)", cluster)
    if (now := node_state()) == "paused":
        run("docker", "unpause", NODE)
    elif now != "running":
        run("docker", "start", NODE)
    until("the cluster", 180, "kubectl", "get", "--raw", "/readyz")
    setup = fingerprint(HERE.parent / "credential-provider.sh", more=RELEASE + inspect.getsource(substrate))
    once("substrate", setup, "Agent Substrate (about two minutes)", substrate)
    entries = allowed()
    for host in sorted({host for host, page in entries if page == SEND and listed(host)}):
        print(f"  {HOME / 'hosts'}: `{SEND}` does not count for {host}. It is on the list that comes with AgentFlick, for reading only.")
    apply(zones(entries, model), {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "model", "namespace": "agentflick-keys"},
                                  "data": {"token": base64.b64encode(secret.encode()).decode()}})
    parts = (HERE.parent / name for name in ("Dockerfile", "pep.yaml", "relay-config.yaml", "worker-egress.yaml"))
    once("gateway", fingerprint(REPO / "agentflick", *parts), "AgentFlick, the gateway", gateway)
    mine = fingerprint(*(HERE / name for name in ("Dockerfile", "start.sh", "door.sh", "sshd_config", "tmux.conf", "sandbox.md", "template.yaml")), HOME / "id.pub", more=variable + model)
    until("Substrate (up to three minutes, if Docker was closed or everything slept for a day)", 300, "kubectl", "ate", "get", "actors", "-a", SPACE)
    once("actor", mine, "the sandbox's image (about a minute)", lambda: actor_template(variable, model, mine))
    note("template", f"claude-{mine}")
    before, now = done().get("hosts"), fingerprint(more=json.dumps([entries, key, model]))
    if before and before != now:  # only a new start of the gateway forgets a line that has gone, and remembers a page for good
        run("kubectl", "-n", "ate-system", "rollout", "restart", "sts/agentflick-egress")
        run("kubectl", "-n", "ate-system", "rollout", "status", "sts/agentflick-egress", "--timeout=300s")
        for name in actors():
            set_policy(name, rules(entries, model, key))
    note("hosts", now)
    return key, model


def node_state() -> str:
    """Docker's word for the state of the cluster, or nothing if there is none."""
    return run("docker", "ps", "-a", "--filter", f"name=^{NODE}$", "--format", "{{.State}}").strip()


def awake() -> None:
    if NODE not in done() or node_state() != "running":
        raise Failed("Everything is asleep, or nothing was started yet. `local.py start` comes first.")


def sure(what: str) -> None:
    print(f"{what}\nType yes: ", end="", flush=True)
    if sys.stdin.readline().strip() != "yes":
        raise Failed("Nothing was changed.")


# --- actors -------------------------------------------------------------------------------------------------------------------------------


def actors() -> dict[str, tuple[str, str]]:
    """The state of every sandbox, and its template. Substrate's own actors, which hold the snapshots of the templates, are not among them."""
    found = json.loads(run("kubectl", "ate", "get", "actors", "-a", SPACE, "-o", "json", timeout=30) or "{}").get("actors", [])
    return {a["metadata"]["name"]: (a["status"]["state"], a["actorTemplate"]["name"]) for a in found if re.fullmatch(".+-[0-9a-f]{6}", a["metadata"]["name"])}


def state(actor: str) -> str | None:
    """Substrate's word for it, or "": there is no such sandbox, or the whole cluster sleeps. None: it is awake and does not answer, so nobody knows."""
    for pause in (2, 10, 0):
        try:
            return actors().get(actor, ("", ""))[0]
        except (Failed, OSError):
            try:
                if node_state() != "running":
                    return ""
            except (Failed, OSError):  # Docker is closed, or `remove` was here
                return ""
        time.sleep(pause)
    return None


def set_policy(actor: str, its_rules: list[dict]) -> None:
    old = json.loads(run("kubectl", "ate", "get", "egress-policy", actor, "-a", SPACE, "-o", "json", check=False) or "{}")
    verb = "update" if old else "create"
    run("kubectl", "ate", verb, "egress-policy", actor, "-a", SPACE, "-f", "-", stdin=json.dumps(({"metadata": old["metadata"]} if old else {}) | {"rules": its_rules}))


def ssh_config() -> str:
    """The agent runs the other end: nothing of the user's own SSH setup (keys, agent, forwarding) may take part."""
    zone = os.path.realpath("/etc/localtime").partition("/zoneinfo/")[2] or "UTC"  # Claude and git show the user's time
    return f"""Host *
  User dev
  ProxyCommand "{sys.executable}" "{Path(__file__).resolve()}" door %n
  IdentityFile "{HOME}/id"
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile "{HOME}/known_hosts/%n"
  StrictHostKeyChecking accept-new
  ControlPath "{HOME}/run/%n"
  ServerAliveInterval 15
  SetEnv TERM=xterm-256color TZ={zone}
  LogLevel ERROR
"""


def door(actor: str) -> None:
    """ssh's ProxyCommand: a connection to the actor through Substrate's router, which takes only HTTP. door.sh is the other end."""
    # The helper ends when this process does, however ssh ends it: then its `read` returns.
    helper = subprocess.Popen(["sh", "-c", 'kubectl-ate proxy actor "$0" 0:8080 -a "$1" & exec 2>&-; read _; kill $!', actor, SPACE], env=ENV, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
    port = next((m[1] for m in (re.match(r"Proxying \S+:(\d+) ->", line) for line in helper.stderr) if m), None)
    if port is None:
        sys.exit("Substrate gives no way to this actor")
    s = socket.create_connection(("127.0.0.1", int(port)))
    s.sendall(b"GET / HTTP/1.1\r\nHost: actor\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
              b"Sec-WebSocket-Key: YWdlbnRmbGljay1kb29yIQ==\r\n\r\n")
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        byte = s.recv(1)
        if not byte or len(head) > 4096:
            sys.exit("the sandbox did not answer")
        head += byte
    if not head.startswith(b"HTTP/1.1 101 "):
        sys.exit(f"the sandbox cannot be reached: {plain(head.decode('latin-1').splitlines()[0])}")
    while True:
        for ready in select.select([s, 0], [], [])[0]:
            data = s.recv(65536) if ready is s else os.read(0, 65536)
            if not data:
                return
            if ready == 0:
                s.sendall(data)
            while ready is s and data:
                data = data[os.write(1, data):]


# --- the project --------------------------------------------------------------------------------------------------------------------------


def git(top: Path, *args: object, **kw) -> str:
    """git in the user's repository. None of its hooks run: they are for the user's own pushes and fetches."""
    return run("git", "-C", top, "-c", "core.hooksPath=/dev/null", "-c", "core.quotePath=true", "-c", "gc.auto=0", "-c", "maintenance.auto=false", *args, **kw)


def lines(text: str) -> list[str]:
    """What git wrote, line by line. `split()` and `splitlines()` also end one at blanks that the name of a branch may have, and the agent chooses those."""
    return [line for line in text.split("\n") if line]


def project(directory: str) -> tuple[Path, str]:
    """(the top of the git project, the name of its sandbox)"""
    top = run("git", "-C", directory, "rev-parse", "--show-toplevel", check=False).strip()
    if not top or not run("git", "-C", top, "rev-parse", "-q", "--verify", "HEAD", check=False):
        raise Failed(f"{directory} is not a git project with a commit. Only what is committed goes into the sandbox.")
    word = re.sub("[^a-z0-9]+", "-", Path(top).name.lower()).strip("-")[:20].strip("-") or "project"  # it is part of a socket's path: at most 104 bytes
    return Path(top), f"{word}-{mark(top)}"


def branch_of(top: Path) -> str:
    """The branch that the user is on, if any. Not by git's short name: it is `heads/v2` where a tag is called `v2` too."""
    return git(top, "symbolic-ref", "-q", "HEAD", check=False).strip().removeprefix("refs/heads/")


def mark(top: Path | str) -> str:
    return hashlib.sha256(str(top).encode()).hexdigest()[:6]


def ours(top: Path) -> str:
    """What the names of the agent's work begin with in the user's repository. Another word if this one is taken: by a remote of the user's, or by the
    repository this is a worktree of. They share their names, and each has a sandbox of its own."""
    free = (top / ".git").is_dir() and not any(name == "agentflick" or alike(name, "agentflick") for name in lines(git(top, "remote")))
    return "agentflick" if free else f"agentflick-{mark(top)}"


def folder(actor: str) -> str:
    """Where the project is in its sandbox."""
    return f"work/{actor[:-7]}"


def address(actor: str) -> str:
    """The project in its sandbox, for git. The way there stands in the address and not in GIT_SSH_COMMAND: while git sends a partial clone, it asks the
    user's own server for the files that are missing here, and no sandbox leads there."""
    return "ext::" + " ".join(part.replace("%", "%%").replace(" ", "% ") for part in (*SSH, actor)) + f" %S {folder(actor)}"


def inside(actor: str, script: str) -> str:
    return run(*SSH, actor, f"set -e; cd {folder(actor)}; {script}", timeout=ANSWER)


def connect(actor: str) -> bool:
    """One connection that all others share: it stays for a minute after the last of them, and it wakes the sandbox up. False: the sandbox was cut off
    in the middle of its work, and is gone. The caller holds `alone(actor)`."""
    end = time.monotonic() + 180
    while not works(*SSH, "-O", "check", actor):
        if (now := state(actor)) == "ACTOR_STATE_CRASHED":  # Substrate notices it only some seconds after it has come up again itself
            return False
        if now == "ACTOR_STATE_SUSPENDED":  # a connection would wake it up too, but not say why it cannot
            until("Substrate's worker", 180, "kubectl", "-n", SPACE, "rollout", "status", f"deploy/{SPACE}", "--timeout=1s")  # too early, and Substrate calls it crashed
            try:
                run("kubectl", "ate", "resume", "actor", actor, "-a", SPACE, timeout=60)
            except Failed as exc:
                if "no worker has room" in str(exc):
                    raise Failed("Docker's memory has no room for one more sandbox: each may use 3 GB. Leave Claude in another project with /exit first, or give Docker more.") from None
        if time.monotonic() > end:
            raise Failed(f"The sandbox {actor} does not answer ({now}). A new one: local.py start --fresh")
        tried = subprocess.run([*SSH, "-M", "-N", "-f", "-o", "ControlPersist=60", "-o", "ConnectTimeout=30", actor], env=ENV, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # it stays: a pipe to it would never end
        if tried.returncode:
            time.sleep(1)
    return True


def suspend(actor: str) -> None:
    """To sleep, with whatever runs in it. The caller holds `alone(actor)`."""
    run(*SSH, "-O", "exit", actor, check=False)
    run("kubectl", "ate", "suspend", "actor", actor, "-a", SPACE, "--mode=sync", timeout=300)


# In the sandbox. `beside refs/heads x/y` names the branches that git cannot have beside x/y: `x`, and all below `x/y/`.
BESIDE = """beside() { git for-each-ref --format='%(refname)' "$1" | while IFS= read -r ref; do
  case "$ref/" in "$1/$2"/?*) printf '%s\\n' "$ref";; *) case "$1/$2/" in "$ref"/?*) printf '%s\\n' "$ref";; esac;; esac; done; }
"""
MAKE_ROOM = BESIDE + """beside refs/remotes/mac "$1" | while IFS= read -r ref; do git update-ref -d "$ref"; done"""
# For the user's branch $1, whose commits are there as mac/$1. No branch changes under a Claude at work, and no commit is lost.
# In a new sandbox $1 is a branch without a commit: the merge makes it the first one, and like any other merge it leaves alone what is in its way.
COME_IN = BESIDE + """if [ "$(git symbolic-ref -q HEAD)" != "refs/heads/$1" ]; then
  if tmux has-session -t claude 2>/dev/null || [ -n "$(git status --porcelain)" ] || [ -n "$(git rev-list -1 HEAD --not --branches --remotes 2>/dev/null)" ]; then
    echo elsewhere; exit; fi
  beside refs/heads "$1" | while IFS= read -r ref; do  # the user has renamed it: it may go, unless the agent has a commit there that the user has not
    [ -z "$(git rev-list -1 "$ref" --not --remotes)" ] || exit 1
    git checkout -q --detach; git update-ref -d "$ref"
  done || { echo elsewhere; exit; }
  git checkout -q "$1" -- 2>/dev/null || git checkout -q --no-track -b "$1" "refs/remotes/mac/$1"
fi
git merge -q --ff-only "refs/remotes/mac/$1" 2>/dev/null || echo apart"""


def send(top: Path, actor: str, branch: str) -> None:
    """The commits go in. The agent's own branch moves only if that loses nothing."""
    who = {name: git(top, "config", name, check=False).strip() or default for name, default in (("user.name", "agent"), ("user.email", "agent@localhost"))}
    names = git(top, "rev-parse", "--show-object-format").strip()
    run(*SSH, actor, f"git init -q -b {shlex.quote(branch)} --object-format={names} {folder(actor)}", timeout=ANSWER)
    inside(actor, "git config receive.shallowUpdate true; git config uploadpack.allowAnySHA1InWant true; "  # `save` asks for commits, which may have a child by then
           + "; ".join(f"git config {name} {shlex.quote(value)}" for name, value in who.items()) + f"; sh -c {shlex.quote(MAKE_ROOM)} sh {shlex.quote(branch)}")
    git(top, "-c", "protocol.ext.allow=always", "-c", "push.pushOption=", "push", "--quiet", "--no-verify", "--no-signed", "--no-follow-tags", "--recurse-submodules=no",
        "--force", address(actor), f"HEAD:refs/remotes/mac/{branch}", timeout=1800)
    said = inside(actor, f"sh -c {shlex.quote(COME_IN)} sh {shlex.quote(branch)}").split()
    if said:
        why_not = "both sides have moved" if "apart" in said else "there is open work on another branch"
        print(f"  Your new commits are in the sandbox as `{plain(f'mac/{branch}')}`, but the agent does not stand on them: {why_not}. Ask Claude to merge them.")


# The files as they are, committed or not, as a commit of their own. The same files give the same commit. It says which it left out: one of a gigabyte
# that keeps changing would fill the Mac's disk, two minutes at a time. What cannot be read, or is a git repository of its own, keeps no other file in there.
NOW = r"""export GIT_INDEX_FILE=.git/agentflick-index; rm -f $GIT_INDEX_FILE.lock; cp .git/index $GIT_INDEX_FILE 2>/dev/null || rm -f $GIT_INDEX_FILE
git ls-files -mo --exclude-standard -z | perl -0ne 'chomp; print ":(exclude,literal)$_\0" if -s $_ > 5e7' > .git/agentflick-big
git add -A --ignore-errors --pathspec-from-file=.git/agentflick-big --pathspec-file-nul || [ $? = 1 ]
git ls-files -mo --exclude-standard -z | perl -0ne 'chomp; print "$_\n" if -d $_ || !-r $_ && -e $_ || -s $_ > 5e7'
git ls-files -s -z | perl -0ne 'chomp; print "$1/\n" if /^160000 .*?\t(.*)/s && -d "$1/.git"'
tree=$(git write-tree); head=$(git rev-parse -q --verify HEAD || :)
if [ -n "$head" ] && [ $tree = $(git rev-parse $head^{tree}) ]; then now=$head; else
  export GIT_AUTHOR_DATE=$(git log -1 --format=%cI 2>/dev/null || echo 2000-01-01T00:00:00Z); export GIT_COMMITTER_DATE=$GIT_AUTHOR_DATE
  now=$(git commit-tree $tree ${head:+-p $head} -m 'not committed yet'); fi
git update-ref refs/agentflick/now $now"""
# The branches, the one worked on last first. A name with a character that git allows in none is not git's.
BRANCHES = "git for-each-ref --sort=-committerdate --format='%(objectname) %(refname)' refs/heads refs/agentflick/now"
BRANCH = re.compile(r"([0-9a-f]{40,64}) refs/(heads/[^\x00-\x20\x7f:?*\[\\^~]+|agentflick/now)")
# What git's check finds in the history of old projects and does no harm. GitLab lets the same three through.
OLD = [word for what in ("zeroPaddedFilemode", "badTimezone", "missingSpaceBeforeDate") for word in ("-c", f"fetch.fsck.{what}=ignore")]


def folded(name: str) -> str:
    """A name as a Mac's disk compares it. `Main` is `main` there, both ways to write an accent are one, and so are a ligature or a long s and plain letters."""
    return unicodedata.normalize("NFD", name).casefold()


def unquoted(name: str) -> str:
    """The name of a file, from the way git writes it: in quotes and with numbers for its odd letters."""
    return name[1:-1].encode().decode("unicode_escape").encode("latin-1").decode(errors="replace") if name.startswith('"') else name


def alike(a: str, b: str) -> bool:
    """Whether a Mac's disk cannot hold both names."""
    x, y = folded(a) + "/", folded(b) + "/"
    return a != b and (x.startswith(y) or y.startswith(x))


def save(top: Path, actor: str) -> None:
    """The agent's work comes out: its branches as `agentflick/...`, its files as they are now as `agentflick/now`. Nothing is checked out, and a branch
    that is gone in there stays here. The caller holds `alone(actor)`."""
    if not connect(actor):
        raise Failed("The sandbox was cut off. `start` brings back its last sleep.")
    try:
        if left := lines(inside(actor, NOW)):
            print(plain(f"  Only in the sandbox: {some(left)}. Each is bigger than 50 MB, cannot be read, or is a git repository of its own."))
    except Failed:
        print("  What the agent has not committed could not be saved this time. Its branches follow.")
    # Asked for one by one and by commit, never `refs/heads/*`: what the sandbox's git lists on its own could be anything, and without end.
    commits = {name.removeprefix("heads/") if name != "agentflick/now" else "": commit for commit, name in map(re.Match.groups, BRANCH.finditer(inside(actor, BRANCHES)))}
    now, mine = commits.pop("", None), branch_of(top)
    names = sorted(commits, key=lambda name: name != mine)
    if older := names[MANY:]:
        print(plain(f"  Only in the sandbox, because at most {MANY} branches come out, the ones worked on last: {some(older)}"))
    del names[MANY:]  # before each is compared with each
    if twins := [name for name in names if name != mine and any(alike(name, other) for other in names)]:  # every second fetch would put the one in the place of the other
        print(plain(f"  Only in the sandbox, because this Mac's disk does not tell their names apart: {some(twins)}. Ask Claude to rename them."))
    wanted = {f"refs/remotes/{ours(top)}/{name}": commits[name] for name in names if name not in twins} | ({f"refs/{ours(top)}/now": now} if now else {})
    if not wanted:
        raise Failed("There is no branch in the sandbox.")

    def fetch(refs: list[str], end: float) -> None:
        git(top, "-c", "protocol.ext.allow=always", "-c", "fetch.fsckObjects=true", *OLD, "fetch", "--no-prune", "--no-tags", "--no-prune-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--no-auto-maintenance",
            "--stdin", address(actor), stdin="".join(f"+{wanted[ref]}:{ref}\n" for ref in refs), timeout=max(1, end - time.monotonic()), memory=GIT_MEMORY)

    def bring(refs: list[str], end: float) -> None:
        try:
            fetch(refs, end)
        except Failed as exc:
            if "some local refs could not be updated" not in str(exc):
                raise
            keep(top)  # a branch `x` in there has become `x/y`, and git cannot have both
            for ref in lines(git(top, "for-each-ref", "--format=%(refname)", f"refs/remotes/{ours(top)}")):
                if ref not in wanted:
                    git(top, "update-ref", "-d", ref)
            fetch(refs, end)
    here = lines(git(top, "for-each-ref", "--format=%(objectname) %(refname)", f"refs/remotes/{ours(top)}", f"refs/{ours(top)}/now"))
    new, refused = [ref for ref, commit in wanted.items() if f"{commit} {ref}" not in here], []
    try:
        if new:
            bring(new, time.monotonic() + 600)
    except Ended:
        raise
    except Failed as exc:  # git takes all or nothing, and its check may refuse a single commit: so one by one
        end = time.monotonic() + 600
        for ref in new:
            try:
                bring([ref], end)
            except Ended:
                raise
            except Failed:
                refused.append("the files as they are now" if ref == f"refs/{ours(top)}/now" else ref.removeprefix(f"refs/remotes/{ours(top)}/"))
        if len(refused) == len(new):
            raise exc
        print(plain(f"  Only in the sandbox, because git refused it: {some(refused)}. The reason is in {HOME / 'log'}."))


def asleep() -> float:
    """Grows only while this Mac sleeps: one of the two clocks stands still then."""
    return time.time() - time.monotonic()


def saver(directory: str) -> None:
    """Runs by itself as long as the sandbox does, with or without a terminal: when Docker is closed, what was not saved is gone.

    It also renews the sandbox's way out after the Mac has slept. Substrate's certificate for it is good for an hour, and is renewed by a clock that
    stands still while the Mac sleeps: the sandbox could be without a network for most of an hour. One that has just been woken up gets a new one."""
    top, actor = project(directory)
    with open(HOME / "run" / f"{actor}.saver", "w") as only_one:
        try:
            fcntl.flock(only_one, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        saved, slept = time.monotonic(), asleep()
        while True:
            before = asleep()
            time.sleep(10)
            if not os.path.exists(only_one.name):  # `remove`
                return
            old = asleep() - slept > 300
            if asleep() - before > 5 or not old and time.monotonic() - saved < SAVE_EVERY:  # the first: awake, but maybe only for some seconds
                continue
            with alone(actor):
                if (now := state(actor)) is None:
                    saved = time.monotonic()
                    continue
                if now != "ACTOR_STATE_RUNNING":  # to look into it would wake it up
                    return
                try:
                    save(top, actor)
                    if old:
                        suspend(actor)
                        connect(actor)
                        slept = asleep()
                except Failed:
                    pass  # it is in the log, and the next one may work
                saved = time.monotonic()


def unmerged(top: Path) -> dict[str, str]:
    """What came out of the sandbox and is not in the user's branch: name -> commit. Of two names for one commit the branch counts."""
    found = lines(git(top, "for-each-ref", "--no-merged", "HEAD", "--format=%(objectname) %(refname)", f"refs/{ours(top)}", f"refs/remotes/{ours(top)}"))
    return {ref: commit for commit, ref in dict(line.split(" ", 1) for line in found).items()}


def keep(top: Path) -> None:
    """The sandbox goes, or back to an older state: the next save would replace what it had saved."""
    kept = git(top, "for-each-ref", "--format=%(objectname)", f"refs/{ours(top)}/kept-*", f"refs/{ours(top)}/kept-*/**").split()
    for ref, commit in unmerged(top).items():
        if commit not in kept:  # .../kept-TIME/BRANCH, and .../kept-TIME-now: a branch in there may be called `now` too
            name = ref.replace(f"refs/remotes/{ours(top)}/", "/").replace(f"refs/{ours(top)}/", "-")
            git(top, "update-ref", f"refs/{ours(top)}/kept-{time.strftime('%m%d-%H%M%S')}{name}", commit)


def some(names: list[str]) -> str:
    return ", ".join(names[:10]) + (f" and {len(names) - 10} more" if len(names) > 10 else "")


def report(top: Path) -> None:
    refs, files = unmerged(top), set()
    for ref in refs:
        short, base = lines(git(top, "rev-parse", "--abbrev-ref", ref))[0], git(top, "merge-base", "HEAD", ref, check=False).strip()
        count = git(top, "rev-list", "--count", f"HEAD..{ref}").strip()
        try:
            for line in lines(git(top, "diff", "--raw", "--no-renames", base or "HEAD", ref)):
                mode, name = line.split()[1], line.partition("\t")[2]
                if mode in ("100755", "120000", "160000") or RUNS.search(folded(unquoted(name))):  # a program, a link that may lead anywhere, other people's code
                    files.add(name)
        except Failed as exc:
            print(plain(f"  Its files are not looked through, so do that before you merge {shlex.quote(short)}: {exc}"))
        its_files = re.fullmatch(f"refs/{ours(top)}/(kept-.*-)?now", ref)
        # quoted: the agent chose the name, and you may copy it into a command
        print(plain(f"  {shlex.quote(short)}: " + ("the files as they were when this was saved, committed or not" if its_files else f"new commits: {count}")))
    if not refs:
        print("  Nothing new from the sandbox.")
        return
    print("  Look at them with `git diff ...BRANCH`, take them with `git merge BRANCH`.")
    if risky := sorted(files, key=lambda name: (name.count("/"), name)):
        print("  These can run something on your Mac or in your CI, steer an agent there, or are links or submodules. Read them before you merge or push:")
        for name in risky[:30]:
            print(plain(f"    {name}"))
        if len(risky) > 30:  # thirty harmless ones must not hide the next
            everything = HOME / f"read-before-you-merge-{mark(top)}.txt"
            everything.write_text(plain("\n".join(risky)) + "\n")
            print(f"    and {len(risky) - 30} more. All of them: {everything}")


# --- the commands -------------------------------------------------------------------------------------------------------------------------


def start(directory: str, claude: list[str], fresh: bool) -> None:
    top, actor = project(directory)
    branch = branch_of(top)
    if not branch:
        raise Failed("Check out a branch first: the agent works on the branch you are on.")
    if low := low_disk(5):
        sure(f"{low} Start all the same?")
    with alone("start"):
        key, model = install()
        was, template = actors().get(actor, ("", ""))
        if fresh and was:
            try:
                with alone(actor):
                    save(top, actor)
            except Failed:
                print("  The old sandbox does not answer, so its last work could not be fetched.")
            sure("The old sandbox is deleted, with everything in it that was not fetched.")
            run("kubectl", "ate", "delete", "actor", actor, "-a", SPACE)
            was = ""
        if not was:
            print("  a new sandbox", flush=True)
            keep(top)
            (HOME / "known_hosts" / actor).unlink(missing_ok=True)
            run("kubectl", "ate", "create", "actor", actor, "--template", done()["template"], "-a", SPACE)
            set_policy(actor, rules(allowed(), model, key))
        elif template != done()["template"]:
            print("  This project's sandbox was made from an older image. `start --fresh` makes a new one.")
        with alone(actor):
            while not connect(actor):
                print("  The sandbox was cut off without `stop`, for example because Docker was closed. It goes back to its last sleep.\n"
                      f"  What was saved here since then is kept as `{ours(top)}/kept-...`.", flush=True)
                keep(top)
                run("kubectl", "ate", "revert", "actor", actor, "-a", SPACE)
        run(*GATEWAY, "python", "-m", "agentflick.relay.ctl", "end-task", f"{SPACE}/{actor}", check=False)
    with alone(actor):
        send(top, actor, branch)
    if left := git(top, "status", "--porcelain").splitlines():
        print(f"  Only commits go in. Changed files that stay here: {len(left)}")

    subprocess.Popen([sys.executable, __file__, "saver", top], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    command = shlex.join(["claude", *claude]) + " || { echo; echo 'Claude ended with an error. Enter closes this window.'; read _; }"
    while True:
        began = time.monotonic()
        ended = subprocess.run([*SSH, "-t", actor, f"cd {folder(actor)} && exec tmux -u new-session -A -s claude {shlex.quote(command)}"], env=ENV).returncode
        if ended == 255:
            print("\033[?1049l\033[?1000;1002;1003;1004;1006;2004l\033[?25h\033[m", end="", flush=True)  # tmux had no time to give the terminal back
        with alone(actor):
            if state(actor) not in ("ACTOR_STATE_RUNNING", None):  # `stop` in another window, or Docker was closed. To look into it would wake it up
                return print("  The sandbox does not run any more. `start` goes on from its last sleep.")
            if ended == 255 and time.monotonic() - began > 5 and connect(actor):
                continue  # only the line was cut, for example by the saver after the Mac had slept
            try:
                save(top, actor)
            except Failed as exc:
                print(f"  The agent's work is still in the sandbox. Try `fetch`. {exc}")
            report(top)
            if works(*SSH, actor, "tmux has-session -t claude"):
                return print("  Claude goes on working. `start` brings you back to it, `stop` puts it to sleep.")
            return suspend(actor)


def fetch(directory: str) -> None:
    awake()
    top, actor = project(directory)
    with alone(actor):  # first: another window may be about to put it to sleep
        if (was := state(actor)) is None:
            raise Failed("Substrate does not answer. Try again in a minute.")
        if was not in ("ACTOR_STATE_RUNNING", "ACTOR_STATE_SUSPENDED"):
            raise Failed("This project has no sandbox that works. `local.py start` makes one.")
        save(top, actor)
        if was == "ACTOR_STATE_SUSPENDED":
            suspend(actor)
    report(top)


SPENT = "it has sent as much as it may"
REASONS = {
    "egress_policy_block": "not on your list", "plain_http": "http:// (only https leaves)", "not_tls": "not https",
    "read_only_request": "more than reading, or a part of the host that is closed", "model_request": "not a question to the model", "gate_block": SPENT,
    "private_block": "its name leads into a private network, or does not exist",
    "egress_budget": SPENT, "session_budget": SPENT, "cut": SPENT, "dest_budget": "all sandboxes together have sent it as much as they may in a day",
}


def refusals(log: str) -> list[tuple[str, str, str, str]]:
    """From the gateway's event log: (when it was last, sandbox, host, why), the latest at the end. Each once."""
    seen: dict[tuple[str, str, str], float] = {}
    for line in log.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue  # the first line may be cut
        if e.get("decision") == "cut" and e.get("ev") == "close":
            reason = str(e.get("reason", ""))
            if reason == "gate_block" and e.get("zone") == "external_sink":  # there only the pages that the owner allowed, or that a search or a package named
                reason = "egress_policy_block"
            what = (str(e.get("agent", "")).partition("/")[2], str(e["dest"]), REASONS.get(reason, reason))
            seen.pop(what, None)
            seen[what] = e["t"]
    return [(time.strftime("%H:%M", time.localtime(t)), *what) for what, t in seen.items()]


def why() -> None:
    awake()
    found = refusals(run(*GATEWAY, "tail", "-c", "5000000", "/tmp/agentflick/events.jsonl"))[-25:]
    for row in found:
        print(plain("{:6} {:30} {:45} {}".format(*row)))
    if any(row[3] == SPENT for row in found):
        print("Where it has sent as much as it may (4 KB): leave Claude with /exit and `start` again. If that does not help, the 64 KB of this sandbox are used up,\n"
              "and only `start --fresh` helps, which makes a new one.")
    if any(row[3] != SPENT for row in found):
        print("To let the agents read a host: local.py allow HOST, or a single page: local.py allow https://ADDRESS\n"
              "To let them send something to it too: local.py allow HOST --send")
    if not found:
        print("Nothing was refused since the gateway was started.")


def allow(text: str, send: bool = False) -> None:
    awake()
    if send and "://" in text:
        raise Failed("To send is allowed for a whole host. Give only its name: local.py allow HOST --send")
    try:
        host, page = entry(f"{text} {SEND}" if send else text)
    except ValueError as exc:
        raise Failed(str(exc)) from None
    key, _, _, model = login()
    if host == model:
        raise Failed(f"{host} is where the model is. The agents reach it already, for questions to the model and for nothing else.")
    if page in ("", SEND) and listed(host):
        raise Failed(f"{host} is on the list that comes with AgentFlick. What is still refused there would show somebody what the agent reads, or is more than "
                     "reading: it stays closed. To open one page of it, allow its whole https address.")
    sure(f"The agents can then send {host} whatever they have, your code too: 4 KB from one `start` to the next, 64 KB from one sandbox. What they read there "
         f"counts too.\nSay yes only if nobody but you sees what arrives at {host}. Where others have an account, such as a chat or a code host, one of them "
         "may be the one who wrote what the agent read last."
         if page == SEND else
         f"The agents can then read exactly this address, and {host} learns that they did.\nLook at it: it must hold nothing of yours. If an agent wrote it, it may."
         if page else
         f"The agents can then read every address at {host}, and an address can carry your code.\nSay yes only if you know who runs {host}, and if nobody else "
         "sees what is read there.\nNever a host that opens other addresses for you, such as a translator or an archive.")
    with alone("start"):
        entries = allowed()
        if (host, page) not in entries:
            note("hosts", "changed")  # if the line goes again before the next `start`, that one has to take it back in the gateway
            with open(HOME / "hosts", "a") as f:
                f.write(f"\n{f'{host} {SEND}' if page == SEND else page or host}\n")  # the line before may have no end
            entries = allowed()
        apply(zones(entries, model))
        for name in actors():
            if page not in ("", SEND):
                run(*GATEWAY, "python", "-m", "agentflick.relay.ctl", "page", f"{SPACE}/{name}", page)
            set_policy(name, rules(entries, model, key))
        if page in ("", SEND):
            run(*GATEWAY, "python", "-m", "agentflick.relay.ctl", "zone", host, "allowed" if (host, SEND) in entries else "read_only")
    print(f"Allowed. It works in at most ten seconds. To take it back: delete the line from {HOME / 'hosts'}, then `start`.")


def rest() -> None:
    for name, (now, _) in actors().items():
        if now == "ACTOR_STATE_RUNNING":
            print(f"  {name} goes to sleep", flush=True)
            with alone(name):
                suspend(name)


def stop() -> None:
    awake()
    with alone("start"):  # one that is still coming up in another window would wait minutes for a cluster that sleeps
        rest()
        run("docker", "pause", NODE)  # not `docker stop`: Substrate needs two to three minutes to come up again
    print("Everything is asleep and uses no processor. `start` goes on from here. To get its memory back too, close Docker: nothing is lost now.")


def remove() -> None:
    made_here = node_state() and NODE in done()
    sure(f"This deletes the cluster `{CLUSTER}` with every sandbox in it, its images, and what was made in {HOME}.\n"
         "Work that was not fetched is lost. Branches `agentflick/...` in your repositories stay.")
    if made_here:
        run("docker", "rm", "-f", "-v", NODE)
    for image in ("agentflick-egress", "agentflick-claude"):
        run("docker", "image", "rm", f"{REGISTRY}/{image}:local", check=False)
    registry = run("docker", "inspect", "kind-registry", "--format", '{{index .Config.Labels "created-by"}}', check=False).strip()
    if registry == "agent-substrate" and not run("docker", "ps", "-aq", "--filter", "label=io.x-k8s.kind.cluster").strip():
        run("docker", "rm", "-f", "-v", "kind-registry", check=False)
    registry = run("docker", "ps", "-aq", "--filter", "name=^kind-registry$").strip()
    shutil.rmtree(HOME, ignore_errors=True)   # last: run() writes its log in there
    print("Done. Docker keeps what it downloaded and built, about 3 GB: the image kindest/node, which other kind clusters may use (`docker image rm`), and its\n"
          "build cache (`docker builder prune`).")
    if registry:
        print("`kind-registry` stays for your other kind clusters, and in it a copy of the images.")


def main(argv: list[str]) -> None:
    command, *args = argv or ["help"]
    claude = args[args.index("--") + 1:] if "--" in args else []
    args = args[:args.index("--")] if "--" in args else args
    fresh = "--fresh" in args
    args = [a for a in args if a != "--fresh"]
    if command in ("start", "fetch", "why", "allow", "stop", "remove"):
        (HOME / "run").mkdir(mode=0o700, parents=True, exist_ok=True)
        HOME.chmod(0o700)
    if command == "start" and len(args) <= 1:
        start(*(args or ["."]), claude, fresh)
    elif command == "fetch" and len(args) <= 1:
        fetch(*(args or ["."]))
    elif command == "allow" and len(what := [a for a in args if a != "--send"]) == 1:
        allow(*what, send=what != args)
    elif command in ("door", "saver") and len(args) == 1:  # for this command itself
        {"door": door, "saver": saver}[command](*args)
    elif command in ("why", "stop", "remove") and not args:
        {"why": why, "stop": stop, "remove": remove}[command]()
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit(130)
