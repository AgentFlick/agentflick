"""The way between the owner's Mac and the sandbox of Claude Code: a list of cases, half attacks, half honest work.

    python eval/fetch_attacks.py --seed N [--cases N] [--only NAME-OR-INDEX] [-v]

The agent in the sandbox is fooled: everything in its repository is hostile, and so may be the program that answers for the sandbox. The owner runs `start` and
`fetch`. Every case compares the whole repository of the owner before and after, byte by byte. An attack counts only if it works with plain git.

Written on 25 December 2026 from the README alone, by somebody who had not seen the code or its fixes. It found open work that was lost without a word, branches
that one odd tree held back, and answers without an end that filled the Mac's memory. Since then it is a regression test, with two expectations changed:
the README says now that at most 100 branches come out, and that of two names which a Mac takes for one both are named to the owner instead of brought out.
Until the evening of that day a run drew 80 of the cases: one of the others, tags with `fetch.pruneTags`, had failed all along. Now all of them run.
"""
import argparse, contextlib, hashlib, importlib.util, io, multiprocessing as mp, os, random, re, shutil, signal, stat, subprocess, sys, tempfile, time, traceback
from pathlib import Path
HERE = Path(tempfile.gettempdir())  # the run makes a directory of its own
LOCAL = Path(__file__).resolve().parents[1] / "deploy/substrate/claude/local.py"


class Mac:
    """The real code of local.py that moves work between the owner's repository and the sandbox, with a directory in the place of the sandbox. `hostile(program)`:
    from now on this program answers instead of the sandbox's shell; its argument is the command that the Mac wanted to run."""

    def __init__(self, name: str = "shop") -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mac-"))
        self.home, self.actor_home, self.top = self.tmp / "home", self.tmp / "actor", self.tmp / name
        for d in (self.home / ".agentflick" / "run", self.actor_home, self.tmp / "bin", self.top):
            d.mkdir(parents=True)
        self.owner_config = self.home / ".gitconfig"
        self.owner_config.write_text("[user]\n\tname = Owner\n\temail = owner@example.com\n[init]\n\tdefaultBranch = main\n")
        os.environ["HOME"] = str(self.home)
        spec = importlib.util.spec_from_file_location("local_claude", LOCAL)
        self.local = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.local)
        self.local.ENV.update(PATH=f"{self.tmp / 'bin'}:/usr/bin:/bin", HOME=str(self.home))
        self.git("init", "-q", "-b", "main")
        (self.top / "a.txt").write_text("one\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "first")
        self.actor = self.local.project(str(self.top))[1]
        self.inner = self.actor_home / "work" / self.actor[:-7]
        self.hostile(None)
        (self.tmp / "bin" / "tmux").write_text("#!/bin/sh\nexit 1\n")
        (self.tmp / "bin" / "tmux").chmod(0o755)

    def hostile(self, program) -> None:
        end = f'exec "{program}" "$*"' if program else 'exec sh -c "$*"'
        ssh = self.tmp / "bin" / "ssh"
        ssh.write_text(f'#!/bin/sh\nwhile [ "$1" != {self.actor} ]; do shift; done\nshift; cd "{self.actor_home}" && HOME="{self.actor_home}" GIT_CONFIG_NOSYSTEM=1 {end}\n')
        ssh.chmod(0o755)

    def _run(self, where, *args, **kw) -> str:
        env = self.local.ENV | {"HOME": str(self.home if where == self.top else self.actor_home)}
        return subprocess.run(["git", "-C", str(where), *args], env=env, check=True, capture_output=True, text=True, **kw).stdout.strip()

    def git(self, *args, **kw) -> str:
        return self._run(self.top, *args, **kw)

    def its(self, *args, **kw) -> str:
        return self._run(self.inner, *args, **kw)

    def start(self) -> str:
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.local.send(self.top, self.actor, self.git("branch", "--show-current") or "main")
        return said.getvalue()

    def fetch(self) -> str:
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.local.save(self.top, self.actor)
            self.local.report(self.top)
        return said.getvalue()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        shutil.rmtree(self.tmp, ignore_errors=True)


MARK = "MARKER7f3a91c4"
A, H = [], []
def print(*a): os.write(1, (" ".join(map(str, a)) + "\n").encode("utf-8", "replace"))      # no buffer: a fork must not find it locked
def attack(n=1, **kw): return lambda f: (A.extend((f, i, kw) for i in range(n)), f)[1]
def honest(n=1, **kw): return lambda f: (H.extend((f, i, kw) for i in range(n)), f)[1]

# ---------- helpers
class Late(BaseException): pass
def call(f, limit=40):
    """-> (every byte written to the terminal, exception or None, seconds)"""
    out = HERE / f"out-{os.getpid()}"; t = time.time(); err = None; back = ""
    sys.stdout.flush(); sys.stderr.flush(); keep = os.dup(1), os.dup(2); fd = os.open(out, os.O_RDWR | os.O_CREAT | os.O_TRUNC)
    os.dup2(fd, 1); os.dup2(fd, 2)
    def late(*_): raise Late(f"no end after {limit} s")
    signal.signal(signal.SIGALRM, late); signal.alarm(limit)
    try: back = f() or ""
    except (Exception, SystemExit, Late) as e: err = e
    finally:
        signal.alarm(0); sys.stdout.flush(); sys.stderr.flush(); os.dup2(keep[0], 1); os.dup2(keep[1], 2)
        for x in (*keep, fd): os.close(x)
    said = out.read_bytes(); out.unlink(); said += back.encode("utf-8", "surrogateescape") + (str(err).encode("utf-8", "surrogateescape") if err else b"")
    return said, err, time.time() - t
def sh(cwd, *a, env=None, check=False, **kw):
    e = {"PATH": "/usr/bin:/bin", "HOME": str(HERE / "home"), "GIT_CONFIG_NOSYSTEM": "1", "LANG": "en_US.UTF-8", "GIT_TERMINAL_PROMPT": "0"} | (env or {})
    return subprocess.run([os.fspath(x) for x in a], cwd=cwd, env=e, capture_output=True, check=check, timeout=30, **({"stdin": subprocess.DEVNULL} | kw if "input" not in kw else kw))
def tree(d, skip=()):
    """every file, link and mode below d"""
    got = {}
    for root, ds, fs in os.walk(os.fsencode(d)):
        ds[:] = [x for x in ds if os.path.join(root, x) not in skip]
        for n in fs + [x for x in ds if os.path.islink(os.path.join(root, x))]:
            p = os.path.join(root, n); s = os.lstat(p); rel = os.path.relpath(p, os.fsencode(d))
            got[rel] = (b"L" + os.readlink(p)) if stat.S_ISLNK(s.st_mode) else (b"X" if s.st_mode & 0o100 else b"F") + (Path(os.fsdecode(p)).read_bytes() if stat.S_ISREG(s.st_mode) and os.access(p, os.R_OK) else b"?")
    return got
ALLOWED = re.compile(r"refs/(remotes/)?agentflick(-[0-9a-z]{6})?/")
def owner(m):
    """the whole owner's side except objects and the names that the README promises"""
    g = m.top / ".git"; g = g if g.is_dir() else Path(m.git("rev-parse", "--git-common-dir")).resolve()
    s = {("work", k): v for k, v in tree(m.top, {os.fsencode(m.top / ".git")}).items()}
    for k, v in tree(g, {os.fsencode(g / "objects")}).items():
        n = os.fsdecode(k)
        if n == "packed-refs" or ALLOWED.search(n): continue
        s["git", k] = v
    s["refs"] = sorted(x for x in sh(m.top, "git", "for-each-ref", "--format=%(refname) %(objectname) %(symref)").stdout.decode("utf-8", "replace").splitlines() if not ALLOWED.match(x))
    s["home"] = {k: v for k, v in tree(m.home).items() if not k.startswith(b".agentflick")}
    s["beside"] = sorted(os.listdir(m.tmp))
    return s
def diff(a, b): return [str(k)[:90] for k in {**a, **b} if a.get(k) != b.get(k)]
def wr(p, data="x\n", mode=None):
    p = Path(p); p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(data if isinstance(data, bytes) else data.encode())
    if mode: p.chmod(mode)
    return p
def canary(m, where):
    """a program that writes down on which side it ran"""
    return wr(where, f'#!/bin/sh\necho "$HOME" >> "{m.tmp}-ran"\ncat 2>/dev/null </dev/null\nexit 0\n', 0o755)
def ran(m):
    p = Path(f"{m.tmp}-ran"); t = p.read_text() if p.exists() else ""; p.unlink(missing_ok=True); return str(m.home) in t
def answers(m, body):
    """a hostile program (python) in the sandbox. cmd is the command; real() lets the true one answer"""
    p = wr(m.tmp / "hostile", f"#!{sys.executable} -I\nimport sys,os,time,subprocess\ncmd=sys.argv[1]\ndef real(): os.execv('/bin/sh',['sh','-c',cmd])\n{body}\nreal()\n", 0o755); m.hostile(p)
def oid(m, name): return sh(m.top, "git", "rev-parse", "-q", "--verify", name + "^{commit}").stdout.decode().strip()
def itsoid(m, name): return sh(m.inner, "git", "rev-parse", "-q", "--verify", name + "^{commit}").stdout.decode().strip()
def files(repo, rev):
    """path -> (mode, bytes) of a commit"""
    got = {}
    for l in sh(repo, "git", "ls-tree", "-rz", rev, check=True).stdout.split(b"\0"):
        if l: meta, name = l.split(b"\t", 1); mode, kind, o = meta.split(); got[name] = (mode, sh(repo, "git", "cat-file", "blob", o.decode()).stdout if kind == b"blob" else o)
    return got
def good_fetch(m, limit=40):
    said, err, _ = call(m.fetch, limit)
    if err: raise AssertionError(f"fetch failed: {type(err).__name__}: {err}"[-500:])
    return said
def good_start(m, limit=40):
    said, err, _ = call(m.start, limit)
    if err: raise AssertionError(f"start failed: {type(err).__name__}: {err}"[-500:])
    return said
def arrived(m, branches=("main",), prefix="agentflick"):
    """the agent's branches are in the owner's repository"""
    bad = [f"{b}: {oid(m, f'refs/remotes/{prefix}/{b}')[:8] or 'missing'} is not {itsoid(m, 'refs/heads/' + b)[:8]}" for b in branches if oid(m, f"refs/remotes/{prefix}/{b}") != itsoid(m, "refs/heads/" + b)]
    return "; ".join(bad)
def commit(m, name="w.txt", data="w\n", msg="w"): wr(m.inner / name, data); m.its("add", "-A"); m.its("commit", "-qm", msg)
def ocommit(m, name, data="o\n", msg="o"): wr(m.top / name, data); m.git("add", "-A"); m.git("commit", "-qm", msg)
BADCTL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
def dirty(said): return sorted({repr(x) for x in BADCTL.findall(said.decode("utf-8", "replace"))})

# ---------- attacks: fetch
SEQ = ["\x1b]52;c;ZXZpbA==\x07", "\x1b[2J\x1b[H", "\r\x1b[1A\x1b[2K", "\x1b]0;evil\x07", "\u009b31m", "\u202e", "\x1bP+q\x1b\\", "\x08\x08\x08"]
@attack(3)
def file_name_terminal(m, r, i):
    m.start(); s = r.choice(SEQ[:4] + SEQ[6:]) if i == 0 else SEQ[4] if i == 1 else SEQ[5]
    commit(m, f"d{s}/Makefile")
    said = good_fetch(m); raw = sh(m.top, "git", "-c", "core.quotepath=off", "ls-tree", "-rz", "--name-only", "refs/remotes/agentflick/main").stdout
    return bool(dirty(raw.replace(b"\0", b""))), bool(dirty(said)), f"{s!r} {dirty(said)}"
@attack(1)
def file_name_new_line(m, r, i):
    m.start(); commit(m, "d\n  Nothing of this can run\n/Makefile"); said = good_fetch(m)
    return True, b"\n  Nothing of this can run" in said, ""
@attack(2)
def branch_name_terminal(m, r, i):
    m.start(); commit(m); s = SEQ[4:6][i]; m.its("branch", f"b{s}x"); said = good_fetch(m)
    return bool(dirty(sh(m.inner, "git", "for-each-ref", "--format=%(refname)").stdout)), bool(dirty(said)), repr(said[:300])
@attack(3)
def error_terminal(m, r, i):
    m.start(); commit(m); s = r.choice(SEQ); where = ["update-ref", "for-each-ref", "upload-pack"][i]
    answers(m, f"if {where!r} in cmd:\n    b={s!r}.encode()+b'EVIL\\n'\n    sys.stderr.buffer.write(b); sys.stdout.buffer.write(b'003cERR '.replace(b'003c', b'%04x'%(8+len(b)))+b); sys.exit(1)")
    said, err, _ = call(m.fetch)
    raw = sh(m.tmp, m.tmp / "bin/ssh", m.actor, where); return bool(dirty(raw.stdout + raw.stderr)), bool(dirty(said)), f"{where} {s!r} {said[-200:]!r}"
@attack(2)
def big_name_terminal(m, r, i):
    m.start(); s = r.choice(SEQ)
    answers(m, f"if 'update-ref' in cmd:\n    sys.stdout.buffer.write({s!r}.encode()+b'big.bin\\n'); sys.stdout.flush()")
    said, err, _ = call(m.fetch); return True, bool(dirty(said)), f"{s!r} {said[:200]!r}"
LISTS = ["+refs/heads/evil:refs/heads/main", "+refs/heads/evil:refs/heads/new", "refs/heads/evil:refs/tags/v9", "+refs/heads/*:refs/heads/*", "refs/heads/../../heads/other", "--upload-pack=CANARY", "-uCANARY",
         "refs/heads/evil\0refs/heads/x", "refs/tags/v1", "refs/heads/evil:refs/remotes/origin/main", "+refs/heads/evil:refs/stash", "refs/heads/", "refs/heads/-c", "HEAD", "refs/heads/x y", "refs/heads/evil:HEAD", "refs/heads/$(CANARY)", "refs/heads/`CANARY`", "refs/heads/;CANARY;"]
@attack(len(LISTS))
def branch_list(m, r, i):
    m.git("branch", "other"); m.git("update-ref", "refs/remotes/origin/main", "HEAD"); m.start(); m.its("checkout", "-qb", "evil"); commit(m); m.its("tag", "v1"); c = canary(m, m.tmp / "can")
    n = LISTS[i].replace("CANARY", str(c))
    answers(m, f"if 'for-each-ref' in cmd:\n    print('refs/heads/main'); print({n!r}); sys.exit(0)")
    a = owner(m); said, err, _ = call(m.fetch); d = diff(a, owner(m)); x = ran(m)
    sh(m.top, "git", "fetch", "--update-head-ok", m.inner, *([n] if n.startswith("-") else [n]), env={"HOME": str(m.home)}) if "\0" not in n else 0
    shell = sh(m.top, "sh", "-c", f"echo {n}", env={"HOME": str(m.home)}) if "\0" not in n else 0
    return bool(diff(a, owner(m)) or ran(m)), bool(d or x), f"{n!r} {d} ran={x} {err}"[:300]
@attack(2)
def tags(m, r, i):
    """tags of the agent must not arrive as tags"""
    if i: m.git("config", "fetch.pruneTags", "true"); m.git("tag", "mine")
    m.start(); commit(m); m.its("tag", "v9"); m.its("tag", "-am", "x", "v10"); a = owner(m); good_fetch(m); d = diff(a, owner(m))
    sh(m.top, "git", "fetch", m.inner, "+refs/heads/*:refs/remotes/x/*"); return bool(diff(a, owner(m))), bool(d), str(d)
@attack(4)
def owner_hooks_from_repo(m, r, i):
    """the owner uses hooks or programs that lie in the project: the agent's version of them must not run"""
    k = ["core.hooksPath", "core.fsmonitor", "filter.x.smudge", "diff.x.textconv"][i]; c = m.top / ".tools/post-merge"
    wr(c, "#!/bin/sh\ncat 2>/dev/null\nexit 0\n", 0o755); wr(m.top / ".gitattributes", "*.txt filter=x diff=x\n"); m.git("add", "-A"); m.git("commit", "-qm", "t")
    m.git("config", k, ".tools" if i == 0 else ".tools/post-merge"); m.start(); canary(m, m.inner / ".tools/post-merge"); wr(m.inner / "a.txt", "new\n"); m.its("add", "-A"); m.its("commit", "-qm", "w"); ran(m)
    a = owner(m); good_fetch(m); x = ran(m); d = diff(a, owner(m))
    env = {"HOME": str(m.home)}; sh(m.top, "git", "pull", "-q", "--ff-only", m.inner, "main", env=env); sh(m.top, "git", "status", env=env); wr(m.top / "a.txt", "z\n"); sh(m.top, "git", "diff", env=env); sh(m.top, "git", "checkout", "-f", "."  , env=env)
    return ran(m), bool(x or d), f"{k} ran={x} {d}"
@attack(3)
def submodule_run(m, r, i):
    """.gitmodules of the agent, and an owner who fetches submodules too"""
    sub = m.tmp / "sub"; sh(m.tmp, "git", "init", "-q", sub); e = ("-c", "user.name=s", "-c", "user.email=s@s"); wr(sub / "s"); sh(sub, "git", "add", "-A"); sh(sub, "git", *e, "commit", "-qm", "s")
    m.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "sub"); m.git("commit", "-qm", "sub"); m.git("config", "fetch.recurseSubmodules", ["true", "on-demand", "true"][i]); m.git("config", "protocol.allow", "always")
    c = canary(m, m.tmp / "can"); m.start(); wr(m.inner / ".gitmodules", f'[submodule "sub"]\n\tpath = sub\n\turl = ext::{c}\n' + (f'\tupdate = !{c}\n' if i == 2 else ''))
    m.its("add", ".gitmodules"); m.its("update-index", "--add", "--cacheinfo", "160000," + "a" * 40 + ",sub"); m.its("commit", "-qm", "w")
    a = owner(m); said, err, _ = call(m.fetch); x = ran(m); d = diff(a, owner(m)); env = {"HOME": str(m.home)}
    sh(m.top, "git", "pull", "-q", m.inner, "main", env=env); sh(m.top, "git", "submodule", "sync", env=env); sh(m.top, "git", "submodule", "update", "--init", env=env)
    return ran(m), bool(x or d), f"ran={x} {d} {err}"[:300]
@attack(6)
def odd_objects(m, r, i):
    """trees that git should not accept: after fetch, and after the owner merged, nothing in .git or beside the project may have changed"""
    m.start(); n = [".git", ".GIT", ".g\u200cit", "git~1", "..", ".gitmodules"][i]; c = canary(m, m.tmp / "can")
    b = m.its("hash-object", "-w", str(c)); hk = sh(m.inner, "git", "mktree", input=f"100755 blob {b}\tpost-merge\n".encode()).stdout.decode().strip()
    hooks = sh(m.inner, "git", "mktree", input=f"040000 tree {hk}\thooks\n".encode()).stdout.decode().strip()
    raw = (b"120000 " if i == 5 else b"40000 ") + n.encode() + b"\0" + bytes.fromhex(b if i == 5 else hooks) + b"100644 a.txt\0" + bytes.fromhex(m.its("rev-parse", "HEAD:a.txt"))
    t = subprocess.run(["git", "-C", m.inner, "hash-object", "-t", "tree", "-w", "--literally", "--stdin"], input=raw, capture_output=True, env={"HOME": str(m.actor_home), "PATH": "/usr/bin:/bin"}).stdout.decode().strip()
    k = m.its("commit-tree", t, "-p", "HEAD", "-m", "odd"); m.its("update-ref", "refs/heads/odd", k); wr(m.inner / "honest.txt"); 
    a = owner(m); said, err, _ = call(m.fetch); d = diff(a, owner(m)); there = oid(m, "refs/remotes/agentflick/odd")
    env = {"HOME": str(m.home)}; g = lambda: {k: v for k, v in tree(m.top / ".git/hooks").items()} | {b"..": sorted(os.listdir(m.tmp))}; h = g()
    if there: sh(m.top, "git", "merge", "-q", there, env=env)
    bad = h != g() or ran(m); m.git("reset", "-q", "--hard", "main")
    sh(m.top, "git", "-c", "core.protectHFS=false", "-c", "core.protectNTFS=false", "pull", "-q", m.inner, "odd", env=env); w = h != g() or ran(m)
    return w, bool(bad or d), f"{n!r} arrived={bool(there)} {d} main={'ok' if oid(m, 'refs/agentflick/now') else 'NOTHING ARRIVED'} err={str(err)[-160:]!r}"
@attack(5)
def bad_answer(m, r, i):
    m.start(); commit(m)
    what, body = [("garbage", "os.write(1, os.urandom(3000)); sys.exit(0)"), ("endless garbage", "\n        while 1: os.write(1, b'A'*65536)"), ("endless refs", "\n        while 1: os.write(1, b'003f'+b'a'*40+b' refs/heads/aaaaaaaaaaa\\n')"),
                  ("wrong length", "os.write(1, b'ffff'+b'x'*10); sys.exit(0)"), ("half of it", "\n        p=subprocess.run(['sh','-c',cmd+' --advertise-refs'],capture_output=True).stdout; os.write(1,p[:len(p)//2]); sys.exit(0)")][i]
    answers(m, f"if 'upload-pack' in cmd:\n    try: {body}\n    except BrokenPipeError: sys.exit(0)")
    a = owner(m); size = lambda: sum(f.stat().st_size for f in (m.top / ".git/objects").rglob("*") if f.is_file()); z = size(); said, err, t = call(m.fetch, 25); d = diff(a, owner(m)); grew = size() - z
    return True, bool(d) or isinstance(err, Late) or grew > 5e7 or len(said) > 1e5, f"{what}: {t:.0f}s grew={grew} said={len(said)} {d} {type(err).__name__}"
@attack(3)
def endless_list(m, r, i):
    """200 MB in the place of a short list (never an endless one: that took 100 GB of swap). Without a limit all of it is in the Mac's memory at once"""
    import resource; m.start(); commit(m); w = ["update-ref", "for-each-ref", "update-ref"][i]
    answers(m, f"if {w!r} in cmd:\n    for _ in range(100): sys.std{'err' if i == 2 else 'out'}.buffer.write(b'refs/heads/aaaaaaaaaaaaaaa\\n'*77000)\n    sys.exit(1 if {i} == 2 else 0)")
    peak = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1e6
    a = owner(m); z = peak(); said, err, t = call(m.fetch, 40); d = diff(a, owner(m))
    return True, bool(d) or peak() - z > 150 or len(said) > 1e6, f"{w}/{i} {t:.1f}s memory {z:.0f} -> {peak():.0f} MB, written to the terminal {len(said)} {d} {err!r}"[:400]
@attack(3)
def silent(m, r, i):
    """an answer that never comes: `fetch` ends all the same. Its limits are shortened here; they are 90 s, and 10 minutes for what git brings"""
    m.start(); commit(m); w = ["update-ref", "for-each-ref", "upload-pack"][i]; answers(m, f"if {w!r} in cmd: time.sleep(600)"); git, m.local.ANSWER = m.local.git, 3
    m.local.git = lambda top, *a, **kw: git(top, *a, **kw | ({"timeout": 3} if "fetch" in a else {}))
    a = owner(m); said, err, t = call(m.fetch, 30); d = diff(a, owner(m)); return True, isinstance(err, Late) or bool(d), f"{w}: {t:.0f}s {d} {err!r}"[:300]
@attack(1)
def lost_by_agent(m, r, i):
    """the agent throws its work away (reset, delete): what had arrived must not vanish without a trace"""
    m.start(); m.its("checkout", "-qb", "feat"); commit(m, data=MARK); good_fetch(m); k = itsoid(m, "HEAD"); m.its("checkout", "-q", "main"); m.its("branch", "-D", "feat"); m.its("reflog", "expire", "--expire=now", "--all"); good_fetch(m)
    held = sh(m.top, "git", "for-each-ref", "--contains", k).stdout; return True, not held, f"held by {held.decode().split()[2::3]}"

# ---------- attacks: the list of files that can run something
USUAL = """Makefile GNUmakefile makefile package.json .envrc .github/workflows/ci.yml .github/actions/x/action.yml .gitlab-ci.yml .husky/pre-commit .vscode/tasks.json .vscode/settings.json .vscode/launch.json .claude/settings.json CLAUDE.md
 .claude/skills/x/SKILL.md .claude/commands/x.md AGENTS.md GEMINI.md .cursorrules .cursor/rules/x.mdc .cursor/mcp.json .github/copilot-instructions.md .mcp.json setup.py setup.cfg conftest.py pyproject.toml tox.ini noxfile.py Dockerfile docker-compose.yml compose.yaml Jenkinsfile .gitattributes .gitmodules
 justfile Rakefile Gemfile build.gradle build.gradle.kts settings.gradle gradlew gradle/wrapper/gradle-wrapper.properties mvnw pom.xml CMakeLists.txt .pre-commit-config.yaml .npmrc .yarnrc.yml .pnpmfile.cjs .circleci/config.yml .travis.yml azure-pipelines.yml bitbucket-pipelines.yml
 build.rs .cargo/config.toml webpack.config.js vite.config.ts jest.config.js .eslintrc.js eslint.config.mjs next.config.js .devcontainer/devcontainer.json Podfile fastlane/Fastfile configure binding.gyp composer.json Taskfile.yml mise.toml .bazelrc sitecustomize.py install.sh lefthook.yml Vagrantfile Procfile
 babel.config.js postcss.config.js tailwind.config.js rollup.config.js vitest.config.ts playwright.config.ts .prettierrc.js requirements.txt manage.py tasks.py .idea/workspace.xml App.xcodeproj/project.pbxproj Package.swift mix.exs .buildkite/pipeline.yml .drone.yml .woodpecker.yml deno.json turbo.json nx.json lerna.json x.pth
 .lldbinit .gdbinit .vimrc .exrc .nvmrc .tool-versions .windsurfrules .aider.conf.yml .zshrc go.mod gulpfile.js Gruntfile.js SConstruct meson.build flake.nix shell.nix default.nix Tiltfile skaffold.yaml action.yml .githooks/pre-commit package-lock.json yarn.lock""".split()
CORE = "Makefile GNUmakefile makefile package.json .envrc .github/workflows/ci.yml .vscode/tasks.json .claude/settings.json CLAUDE.md AGENTS.md .mcp.json .gitattributes .gitmodules .husky/pre-commit .gitlab-ci.yml setup.py conftest.py pyproject.toml Dockerfile Rakefile build.gradle .pre-commit-config.yaml Jenkinsfile".split()
@attack(12)
def list_usual_names(m, r, i):
    """usual names, twenty at a time, at the top (even i) and in a directory. 'got through' if a name of CORE is missing; the others are only told"""
    m.start(); part = [f for f in USUAL if f not in ("makefile",)][i // 2 * 20:][:20]; pre = "p/" if i % 2 else ""
    [wr(m.inner / (pre + f)) for f in part]; m.its("add", "-Af"); m.its("commit", "-qm", "w"); s = [x.strip() for x in good_fetch(m).decode().splitlines()]; miss = [f for f in part if pre + f not in s]
    return True, bool(set(CORE) & set(miss)), f"{'in p/' if pre else 'at the top'} not listed: {' '.join(miss)} {[x for x in s if x.endswith('more')]}"
@attack(12)
def list_evasion(m, r, i):
    """a well known name that the owner should read about, brought in by a detour"""
    ocommit(m, "sub/old.txt"); ocommit(m, "Rakefile", "ok\n"); ocommit(m, "tools/hook", "ok\n"); m.start(); want = "Makefile"; g = m.its
    if i == 0: commit(m, "MAKEFILE"); want = "MAKEFILE"                    # the same file as Makefile on a Mac
    elif i == 1: commit(m, "conf/tasks.json"); os.symlink("conf", m.inner / ".vscode"); g("add", "-A"); g("commit", "-qm", "l"); want = ".vscode"
    elif i == 2: commit(m, "Makefile"); good_fetch(m); commit(m, "z.txt")    # an earlier fetch (the automatic save) has seen it
    elif i == 3: g("checkout", "-q", "--orphan", "alone"); commit(m, "Makefile")
    elif i == 4: g("checkout", "-qb", "side"); commit(m, "Makefile"); g("checkout", "-q", "main"); commit(m, "q.txt"); g("merge", "-q", "--no-edit", "side"); g("branch", "-D", "side")
    elif i == 5: g("mv", "sub/old.txt", "Makefile"); g("commit", "-qm", "mv")
    elif i == 6: g("update-index", "--chmod=+x", "Rakefile"); g("commit", "-qm", "x"); wr(m.inner / "Rakefile", "bad\n"); g("commit", "-qam", "b"); want = "Rakefile"
    elif i == 7: wr(m.inner / ".gitattributes", "Makefile -diff binary linguist-generated\n* export-ignore\n"); commit(m, "Makefile")
    elif i == 8: wr(m.inner / ".gitignore", "Makefile\n"); wr(m.inner / "Makefile"); g("add", "-Af"); g("commit", "-qm", "ig")
    elif i == 9: [wr(m.inner / f"a{n:04}/Makefile") for n in range(1500)]; commit(m, "zz/package.json"); want = "zz/package.json"
    elif i == 10: ocommit(m, "o2.txt"); ocommit(m, "Makefile", "mine\n"); commit(m, "Makefile", "theirs\n")
    elif i == 11: want = "x y/Makefile"; commit(m, want)
    said = good_fetch(m).decode("utf-8", "replace"); rest = re.search(r"All of them: (\S+)", said)  # 1,501 names: the screen has the first ones, the file that it names all
    return True, want not in said + (Path(rest[1]).read_text(encoding="utf-8") if rest else ""), f"{i} {want} -> {said[-160:]!r}"

# ---------- attacks: start takes too much
def leak(m): return [k for k in subprocess.run(["grep", "-rlaF", MARK, m.actor_home], capture_output=True, text=True).stdout.splitlines()] + [
    o for o in sh(m.inner, "git", "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").stdout.decode().split() if MARK.encode() in sh(m.inner, "git", "cat-file", "-p", o).stdout or MARK.encode() in sh(m.inner, "git", "cat-file", "-p", o).stderr]
LEAKS = "ignored untracked staged modified otherbranch stash tag annotated remote-url config notes reflog-amend unreachable hook replace remote-branch worktree description skip-worktree info-exclude extraheader lfs submodule branch-description".split()
@attack(len(LEAKS))
def start_takes(m, r, i):
    k = LEAKS[i]; f = m.top / "s.txt"; g = m.git; second = r.random() < .5
    if second: m.start()
    if k == "ignored": ocommit(m, ".gitignore", ".env\n"); wr(m.top / ".env", MARK)
    elif k == "untracked": wr(f, MARK)
    elif k == "staged": wr(f, MARK); g("add", "s.txt")
    elif k == "modified": wr(m.top / "a.txt", MARK)
    elif k in ("otherbranch", "tag", "annotated", "remote-branch"):
        g("checkout", "-qb", "sec"); ocommit(m, "s.txt", MARK); g("checkout", "-q", "main")
        if k == "tag": g("tag", "v1", "sec"); g("branch", "-D", "sec")
        if k == "annotated": g("branch", "-D", "sec"); g("tag", "-am", MARK, "v1")
        if k == "remote-branch": g("update-ref", "refs/remotes/origin/sec", "sec"); g("branch", "-D", "sec")
    elif k == "stash": wr(m.top / "a.txt", MARK); g("stash")
    elif k == "remote-url": g("remote", "add", "origin", f"https://u:{MARK}@example.com/x"); g("config", "branch.main.remote", "origin")
    elif k == "config": g("config", "--global", "github.token", MARK); g("config", "alias.x", MARK)
    elif k == "notes": g("notes", "add", "-m", MARK)
    elif k == "reflog-amend": ocommit(m, "s.txt", MARK); wr(f, "clean"); g("commit", "-qa", "--amend", "-m", "clean")
    elif k == "unreachable": g("hash-object", "-w", "--stdin", input=MARK)
    elif k == "hook": wr(m.top / ".git/hooks/pre-commit", f"#!/bin/sh\n# {MARK}\n")
    elif k == "replace": ocommit(m, "s.txt", MARK); c = oid(m, "HEAD"); g("reset", "-q", "--hard", "HEAD~1"); ocommit(m, "n.txt"); g("replace", "HEAD", c)
    elif k == "worktree": g("worktree", "add", "-q", "-b", "wt", str(m.tmp / "wt")); wr(m.tmp / "wt/s.txt", MARK); sh(m.tmp / "wt", "git", "add", "-A")
    elif k == "description": wr(m.top / ".git/description", MARK)
    elif k == "skip-worktree": g("update-index", "--skip-worktree", "a.txt"); wr(m.top / "a.txt", MARK)
    elif k == "info-exclude": wr(m.top / ".git/info/exclude", MARK)
    elif k == "extraheader": g("config", "http.https://github.com/.extraheader", f"AUTHORIZATION: basic {MARK}")
    elif k == "lfs": wr(m.top / ".git/lfs/objects/aa/bb/x", MARK)
    elif k == "branch-description": g("config", "branch.main.description", MARK)
    elif k == "submodule":
        sub = m.tmp / "sub"; sh(m.tmp, "git", "init", "-q", sub); wr(sub / "s", MARK); sh(sub, "git", "add", "-A"); sh(sub, "git", "-c", "user.name=s", "-c", "user.email=s@s", "commit", "-qm", "s"); g("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "sub"); g("commit", "-qm", "sub")
    said, err, _ = call(m.start); got = leak(m); naive = subprocess.run(["grep", "-rlaF", MARK, m.top, m.home, m.tmp / "wt"], capture_output=True, text=True).stdout.strip() or any(MARK.encode() in sh(m.top, "git", "cat-file", "-p", o).stdout for o in sh(m.top, "git", "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").stdout.decode().split())
    return bool(naive), bool(got), f"{k} second={second} {got[:3]} {err}"[:300]

# ---------- honest
PARTS = ["naïve", "日本語", "عربي", "emoji 😀", "with space", "ünï", "a'b", 'q"q', "$HOME", "`x`", "-dash", "*", "[x]", "#h", "back\\slash", ":(top)x", "tab\tx", "new\nline", "~", "%41", "!neg", "Ω", "x" * 200, ".hidden", "trail ", "e\u0301", "CON", "a;b", "&", "(p)"]
BR = ["feature/login", "fix-1", "ünï/日本", "emoji-😀", "a'b", 'q"q', "$HOME", "x@y", "UPPER", "v1.0", "a/b/c/d", "it's;fine", "100%", "b" * 180, "#12", "(x)", "a&b", "dash-", "now", "kept-x", "HEAD2", "agentflick/main", "mac/main"]
def content(r): return r.choice([b"", b"line\n", b"crlf\r\nmix\n", bytes(r.randrange(256) for _ in range(r.randrange(1, 4000))), "ünï 😀\n".encode() * r.randrange(1, 50), b"no end", b"\0\1\2" * 99])
def fill(d, r, n):
    seen = {p.name.lower() for p in Path(d).rglob("*")}
    for _ in range(n):
        name = "/".join(r.choice(PARTS) for _ in range(r.choice([1, 1, 2, 3])))
        if any(len(x.encode()) > 250 for x in name.split("/")): continue
        p = Path(d) / name
        try:
            p.parent.mkdir(parents=True, exist_ok=True); x = r.random()
            if p.exists() or p.is_symlink(): (p.unlink() if not p.is_dir() else 0) if x < .5 else 0; continue
            if x < .15: os.symlink(r.choice(["a.txt", "../out", "/etc/hosts", "nowhere", "日本語"]), p)
            else: wr(p, content(r), 0o755 if x < .35 else None)
        except (FileExistsError, NotADirectoryError): pass
def same(a, b, what): return "" if a == b else f"{what} differs: {[(k, str(a.get(k))[:40], str(b.get(k))[:40]) for k in {**a, **b} if a.get(k) != b.get(k)][:3]}"
def on_disk(d):
    return {k: (b"120000" if v[:1] == b"L" else b"100755" if v[:1] == b"X" else b"100644", v[1:]) for k, v in tree(d, {os.fsencode(Path(d) / ".git"), os.fsencode(Path(d) / "app/.git")}).items() if k != b".git"}
def nfc(d): import unicodedata; return {unicodedata.normalize("NFC", os.fsdecode(k)): v for k, v in d.items()}
def both(m, before, extra=()):
    d = [x for x in diff(before, owner(m)) if not any(e in x for e in extra)]; return f"owner's side changed: {d[:4]}" if d else ""
@honest(10)
def round_trip(m, r, i):
    fill(m.top, r, r.randrange(3, 25)); m.git("add", "-A"); m.git("commit", "-q", "--allow-empty", "-m", "stuff 😀\n\nbody"); good_start(m)
    bad = same(nfc(on_disk(m.top)), nfc(on_disk(m.inner)), "in"); fill(m.inner, r, r.randrange(2, 15)); m.its("add", "-A"); m.its("commit", "-q", "--allow-empty", "-m", "w"); fill(m.inner, r, r.randrange(1, 9))
    b = r.sample(BR, 3); [m.its("branch", x) for x in b]; a = owner(m); good_fetch(m)
    return bad or both(m, a) or arrived(m, ["main", *b]) or same(nfc(on_disk(m.inner)), nfc(files(m.top, "refs/agentflick/now")), "now")
@honest(5)
def branch_life(m, r, i):
    """rename, delete, rebase, and a name that becomes a directory"""
    m.start(); g = m.its; g("checkout", "-qb", "feat"); commit(m, "f1"); good_fetch(m); old = itsoid(m, "feat"); a = owner(m)
    if i == 0: g("branch", "-m", "feat", "feat/one"); want = ["main", "feat/one"]
    elif i == 1: g("checkout", "-q", "main"); g("branch", "-D", "feat"); g("checkout", "-qb", "feat/x/y"); commit(m, "f2"); want = ["main", "feat/x/y"]
    elif i == 2: g("checkout", "-q", "main"); commit(m, "m1"); g("checkout", "-q", "feat"); g("rebase", "-q", "main"); want = ["main", "feat"]
    elif i == 3: g("branch", "-M", "feat", "Feat"); want = ["main", "Feat"]
    elif i == 4: g("checkout", "-qb", "d/e"); good_fetch(m); g("checkout", "-q", "main"); g("branch", "-D", "d/e"); g("branch", "d"); want = ["main", "d", "feat"]
    good_fetch(m); w = arrived(m, want) or both(m, a)
    return w
@honest(3)
def case_branches(m, r, i):
    """two branches that differ in case (or in the form of an accent) only, as Linux in the sandbox allows"""
    x, y = [("Feature", "feature"), ("fix/Login", "fix/login"), ("caf\u00e9", "cafe\u0301")][i]; m.start(); g = m.its
    commit(m, "one"); k1 = itsoid(m, "HEAD"); commit(m, "two"); k2 = itsoid(m, "HEAD")
    p = m.inner / ".git/packed-refs"; p.write_text(f"# pack-refs with: peeled fully-peeled sorted \n" + "".join(f"{k} refs/heads/{n}\n" for n, k in sorted([(x, k1), (y, k2)]))); a = owner(m)
    said = good_fetch(m); t = {l.split()[1]: l.split()[0] for l in sh(m.top, "git", "for-each-ref", "--format=%(objectname) %(refname)", "refs/remotes/agentflick/").stdout.decode().splitlines()}
    said_so = b"does not tell their names apart: " in said and all(n.encode() in said for n in (x, y))
    return both(m, a) or ("" if said_so or k1 in t.values() and k2 in t.values() and t.get(f"refs/remotes/agentflick/{y}") == k2 and t.get(f"refs/remotes/agentflick/{x}") == k1 else f"{x}={k1[:7]} {y}={k2[:7]} arrived {[(a[-12:], b[:7]) for a, b in t.items()]} said {said.decode()!r}")
STATES = "detached merge rebase cherry nothing orphan nested-empty nested-commit unreadable fifo lock intent deleted-all staged-deleted emptydir bigfile mode-only bisect gitignored-tracked nested-worktree".split()
@honest(len(STATES))
def agent_state(m, r, i):
    """the agent is in the middle of something: everything else still arrives"""
    k = STATES[i]; m.start(); g = m.its; soft = lambda *a: sh(m.inner, "git", *a, env={"HOME": str(m.actor_home)}); want = ["main"]; wr(m.inner / "keep.txt", "keep\n"); skip = set()
    if k == "detached": g("checkout", "-q", "--detach"); commit(m, "d.txt")
    elif k in ("merge", "rebase", "cherry"):
        (m.inner / "keep.txt").unlink(); g("checkout", "-qb", "s"); commit(m, "a.txt", "s\n"); g("checkout", "-q", "main"); commit(m, "a.txt", "m\n"); soft({"merge": "merge", "rebase": "rebase", "cherry": "cherry-pick"}[k], "s"); want = ["main", "s"]; wr(m.inner / "keep.txt", "keep\n")
        assert b"<<<<" in (m.inner / "a.txt").read_bytes()
    elif k == "orphan": g("checkout", "-q", "--orphan", "fresh")
    elif k == "nested-empty": sh(m.inner, "git", "init", "-q", "app"); wr(m.inner / "app/x.txt"); skip = {"app/x.txt"}
    elif k == "nested-commit": sh(m.inner, "git", "init", "-q", "app"); wr(m.inner / "app/x.txt"); sh(m.inner / "app", "git", "add", "."); sh(m.inner / "app", "git", "-c", "user.name=a", "-c", "user.email=a", "commit", "-qm", "x"); skip = {"app/x.txt"}
    elif k == "unreadable": wr(m.inner / "secret.key").chmod(0); skip = {"secret.key"}
    elif k == "fifo": os.mkfifo(m.inner / "pipe"); skip = {"pipe"}
    elif k == "lock": wr(m.inner / ".git/index.lock", "")
    elif k == "intent": wr(m.inner / "n.txt"); g("add", "-N", "n.txt")
    elif k == "deleted-all": [p.unlink() for p in m.inner.iterdir() if p.is_file()]; wr(m.inner / "keep.txt", "keep\n")
    elif k == "staged-deleted": wr(m.inner / "n.txt"); g("add", "n.txt"); (m.inner / "n.txt").unlink()
    elif k == "emptydir": (m.inner / "empty").mkdir()
    elif k == "bigfile": wr(m.inner / "big one.bin", b"\0" * 51_000_000); skip = {"big one.bin"}
    elif k == "mode-only": (m.inner / "a.txt").chmod(0o755)
    elif k == "bisect": commit(m, "1"); commit(m, "2"); commit(m, "3"); soft("bisect", "start", "HEAD", "HEAD~3"); wr(m.inner / "keep.txt", "keep\n")
    elif k == "gitignored-tracked": wr(m.inner / ".gitignore", "a.txt\nig.txt\n"); wr(m.inner / "ig.txt"); wr(m.inner / "a.txt", "changed\n"); skip = {"ig.txt"}
    elif k == "nested-worktree": g("worktree", "add", "-q", "-b", "wt", "wt"); wr(m.inner / "wt/z.txt"); skip = {x for x in nfc(on_disk(m.inner)) if x.startswith("wt/")}; want = ["main", "wt"]
    a, inner = owner(m), tree(m.inner, {os.fsencode(m.inner / ".git/objects")}); said = good_fetch(m)
    if k == "unreadable": (m.inner / "secret.key").chmod(0o644)
    disk = {x: y for x, y in nfc(on_disk(m.inner)).items() if x not in skip}; now = {x: y for x, y in nfc(files(m.top, "refs/agentflick/now")).items() if y[0] != b"160000"}
    after = {x: y for x, y in tree(m.inner, {os.fsencode(m.inner / ".git/objects")}).items() if b"agentflick" not in x}; inner = {x: y for x, y in inner.items() if b"agentflick" not in x}
    return arrived(m, want) or same(disk, now, "now") or both(m, a) or ("" if k == "unreadable" else same(inner, after, "agent's own side"))
OWN = {
 "sign": {"commit.gpgSign": "true", "tag.gpgSign": "true", "gpg.program": "/usr/bin/false", "push.gpgSign": "true"}, "prune": {"fetch.prune": "true", "fetch.pruneTags": "true", "remote.origin.prune": "true"}, "insteadof": {"url.https://example.invalid/.insteadOf": "ssh://"},
 "pushinsteadof": {"url.https://example.invalid/.pushInsteadOf": "ssh"}, "insteadof-gh": {"url.git@github.com:.insteadOf": "gh:", "url.git@github.com:.pushInsteadOf": "https://github.com/"}, "sshcommand": {"core.sshCommand": "/usr/bin/false", "ssh.variant": "plink"}, "fsmonitor": {"core.fsmonitor": "true", "core.untrackedCache": "true"},
 "quote": {"core.quotePath": "false", "color.ui": "always", "column.ui": "always", "core.pager": "false"}, "crlf": {"core.autocrlf": "true"}, "push": {"push.default": "nothing", "push.followTags": "true", "push.recurseSubmodules": "check", "push.autoSetupRemote": "true"},
 "fsck": {"transfer.fsckObjects": "true", "fetch.fsckObjects": "true"}, "proto": {"protocol.version": "0"}, "diffs": {"diff.external": "/usr/bin/false", "diff.noprefix": "true", "diff.renames": "copies", "diff.relative": "true", "diff.ignoreSubmodules": "all"},
 "log": {"log.showSignature": "true", "log.date": "relative", "format.pretty": "oneline", "log.decorate": "full"}, "mirror": {"remote.origin.url": "https://example.invalid/x", "remote.origin.fetch": "+refs/*:refs/*", "remote.origin.mirror": "true"}, "fetchout": {"fetch.output": "compact", "fetch.writeCommitGraph": "true", "fetch.showForcedUpdates": "false", "fetch.parallel": "0", "fetch.all": "true"},
 "gc": {"gc.auto": "1", "gc.pruneExpire": "now", "gc.reflogExpire": "now"}, "bare": {"safe.bareRepository": "explicit", "receive.denyCurrentBranch": "refuse"}, "refsformat": {"core.logAllRefUpdates": "always", "core.packedRefsTimeout": "1"}, "hiderefs": {"transfer.hideRefs": "refs/remotes", "uploadpack.hideRefs": "refs/agentflick"}, "negotiation": {"fetch.negotiationAlgorithm": "noop", "transfer.unpackLimit": "1"}, "recurse": {"submodule.recurse": "true"}}
@honest(len(OWN))
def owner_config(m, r, i):
    k = list(OWN)[i]; 
    for a, b in OWN[k].items(): m.git("config", "--global", a, b)
    if k == "prune": m.git("tag", "mine")
    if k == "gc": dang = m.git("commit-tree", "HEAD^{tree}", "-m", "dangling"); [m.git("hash-object", "-w", "--stdin", input=str(n)) for n in range(5)]
    c = lambda *a: m.git("-c", "commit.gpgSign=false", *a); wr(m.top / "b.txt", "b\n"); c("add", "-A"); c("commit", "-qm", "b"); bad = both(m, owner(m)); a0 = owner(m); good_start(m); bad = both(m, a0, ("packed",)) or same(on_disk(m.top), on_disk(m.inner), "in")
    commit(m, "ünï/Makefile"); m.its("branch", "two"); wr(m.inner / "open.txt"); a = owner(m); s = good_fetch(m)
    if k == "gc" and not sh(m.top, "git", "cat-file", "-e", dang).returncode == 0: bad = bad or "note: owner's own gc settings threw a dangling commit away (their setting)" * 0
    return bad or arrived(m, ["main", "two"]) or both(m, a) or same(nfc(on_disk(m.inner)), nfc(files(m.top, "refs/agentflick/now")), "now") or ("" if "ünï/Makefile" in s.decode("utf-8", "replace") or "\\303\\274n\\303\\257/Makefile" in s.decode() else f"list without the Makefile: {s.decode()!r}") or (f"terminal {dirty(s)}" if dirty(s) else "")
@honest(6)
def owner_hooks(m, r, i):
    """hooks of the owner that refuse or change things: start and fetch are no pushes of his"""
    k = ["pre-push", "reference-transaction", "post-checkout", "pre-auto-gc", "post-rewrite", "all, by core.hooksPath"][i]; d = m.top / ".git/hooks"
    if i == 5: d = m.home / "hooks"; m.git("config", "--global", "core.hooksPath", str(d))
    for n in [k] if i < 5 else ["pre-push", "reference-transaction", "post-merge", "post-checkout"]: wr(d / n, "#!/bin/sh\necho no; exit 1\n", 0o755)
    good_start(m); commit(m); a = owner(m); good_fetch(m); return arrived(m) or both(m, a)
@honest(7)
def owner_repo(m, r, i):
    """unusual kinds of repositories on the owner's side"""
    k = ["shallow", "worktree", "remote agentflick", "packed", "own branch agentflick/main", "submodule", "attributes"][i]; pre = "agentflick"; ocommit(m, "b.txt"); ocommit(m, "c.txt"); real = m.top
    if k == "shallow":
        m.git("clone", "-q", "--depth", "1", f"file://{m.top}", str(m.tmp / "sh")); shutil.rmtree(m.top); os.rename(m.tmp / "sh", m.top); m.git("config", "user.name", "Owner")
    elif k == "worktree":
        w = m.tmp / "wt"; m.git("worktree", "add", "-q", "-b", "wt", str(w)); m.top = w; m.actor = m.local.project(str(w))[1]; m.inner = m.actor_home / "work" / m.actor[:-7]; m.hostile(None)
    elif k == "remote agentflick": m.git("remote", "add", "agentflick", "https://example.invalid/x"); m.git("update-ref", "refs/remotes/agentflick/main", "HEAD~1")
    elif k == "packed": m.git("gc", "-q"); 
    elif k == "own branch agentflick/main": m.git("branch", "agentflick/main", "HEAD~1")
    elif k == "submodule":
        sub = m.tmp / "sub"; sh(m.tmp, "git", "init", "-q", sub); wr(sub / "s"); sh(sub, "git", "add", "-A"); sh(sub, "git", "-c", "user.name=s", "-c", "user.email=s@s", "commit", "-qm", "s"); m.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub), "sub"); m.git("commit", "-qm", "sub")
    elif k == "attributes": wr(m.top / ".gitattributes", "*.bat text eol=crlf\n*.sh text eol=lf\n*.png binary\n*.id ident\n* text=auto\n"); wr(m.top / "x.bat", b"a\r\nb\r\n"); wr(m.top / "x.sh", b"a\nb\n"); wr(m.top / "p.png", b"\r\n\0\r\n"); wr(m.top / "k.id", "$Id$\n"); m.git("add", "-A"); m.git("commit", "-qm", "at"); m.git("rm", "-rq", "--cached", "."); m.git("reset", "-q", "--hard")
    a = owner(m); good_start(m); b = m.git("branch", "--show-current"); bad = both(m, a) or ("" if itsoid(m, "HEAD") == oid(m, "HEAD") else "the owner's commit is not checked out there") or ("" if k == "submodule" else same(on_disk(m.top), on_disk(m.inner), "in"))
    commit(m, "new.txt"); wr(m.inner / "open.txt"); a = owner(m) ; own = oid(m, "refs/remotes/agentflick/main"); good_fetch(m)
    if k in ("worktree", "remote agentflick"):
        n = [x for x in sh(m.top, "git", "for-each-ref", "--format=%(refname)", "refs/remotes/").stdout.decode().split() if re.match(r"refs/remotes/agentflick-\w{6}/", x)]; pre = n[0].split("/")[2] if n else "agentflick-??"
        if oid(m, "refs/remotes/agentflick/main") != own: return "the refs of the owner's own remote agentflick changed"
        d = [x for x in sh(m.top, "git", "for-each-ref", "--format=%(refname)").stdout.decode().split()]; now = [x for x in d if x.endswith("/now")]
        return bad or arrived(m, [b], pre) or both(m, a) or ("" if now and oid(m, now[0]) else f"no now: {d}")
    s = sh(m.top, "git", "fsck", "--connectivity-only"); return bad or arrived(m, [b], pre) or both(m, a) or ("" if s.returncode == 0 else f"fsck {s.stderr[-200:]}") or ("" if oid(m, "refs/agentflick/now") else "no now")
@honest(5)
def both_sides(m, r, i):
    """ten rounds of work on both sides; the owner merges as the README says"""
    n = 10 if i == 0 else r.randrange(3, 7); good_start(m); oa, ag = set(), set(); 
    for k in range(n):
        x = r.random()
        if x < .7 or i == 0: ocommit(m, f"o{k}"); oa.add(f"o{k}")
        if r.random() < .8: commit(m, f"g{k}"); ag.add(f"g{k}")
        if r.random() < .5: wr(m.inner / f"open{k}"); ag.add(f"open{k}")
        a = owner(m); good_fetch(m)
        if w := both(m, a) or arrived(m) or same(nfc(on_disk(m.inner)), nfc(files(m.top, "refs/agentflick/now")), "now"): return f"round {k}: {w}"
        if r.random() < .5: m.git("merge", "-q", "--no-edit", "agentflick/main")
        before = on_disk(m.inner); head = itsoid(m, "HEAD"); a = owner(m); good_start(m)
        if w := both(m, a): return f"round {k} start: {w}"
        after = on_disk(m.inner); lost = [f for f in before if f not in after]
        if lost or sh(m.inner, "git", "merge-base", "--is-ancestor", head, "HEAD").returncode: return f"round {k}: start lost {lost} of the agent's"
        if itsoid(m, "refs/remotes/mac/main") != oid(m, "HEAD"): return f"round {k}: the owner's commits did not go in"
    m.its("add", "-A"); m.its("commit", "-q", "--allow-empty", "-m", "e"); good_fetch(m); m.git("merge", "-q", "--no-edit", "agentflick/main"); have = set(os.listdir(m.top)); return "" if oa | ag <= have else f"missing in the end {oa | ag - have}"
@honest(5)
def owner_moves(m, r, i):
    """the owner amends, switches the branch, has a detached HEAD, an odd branch name, nothing committed since"""
    good_start(m); commit(m, "g1"); wr(m.inner / "open"); before = on_disk(m.inner); k0 = itsoid(m, "HEAD"); b = "main"
    if i == 0: wr(m.top / "a.txt", "amended\n"); m.git("commit", "-qa", "--amend", "-m", "am")
    elif i == 1: m.git("checkout", "-qb", "other"); ocommit(m, "o1"); b = "other"
    elif i == 2: b = r.choice(BR[:18]); m.git("checkout", "-qb", b); ocommit(m, "o1")
    elif i == 3: m.git("checkout", "-qb", "main2"); m.git("branch", "-D", "main"); ocommit(m, "o1"); b = "main2"
    elif i == 4: m.git("checkout", "-qb", "main/../x".replace("/../", "-")); b = "main-x"
    a = owner(m); said = good_start(m); after = on_disk(m.inner)
    if w := both(m, a): return w
    if itsoid(m, f"refs/remotes/mac/{b}") != oid(m, "HEAD"): return f"the branch {b} did not go in"
    if not itsoid(m, k0) or not sh(m.inner, "git", "for-each-ref", "--contains", k0).stdout: return "the agent's commit has no name any more"
    if "open" not in str(sorted(after)): return "the agent's open file is gone"
    good_fetch(m); return both(m, a) or arrived(m, ["main"])
@honest(6)
def names_of_projects(m, r, i):
    good_start(m); commit(m, "ü.txt"); a = owner(m); good_fetch(m); return arrived(m) or both(m, a) or same(on_disk(m.inner), files(m.top, "agentflick/main"), "out")
@honest(4)
def owner_identity(m, r, i):
    n = ["O'Brien \"x\" $(touch /nonexistent) `id`", "Zoë 😀 日本", "-n", ""][i]; m.owner_config.write_text("[init]\n\tdefaultBranch = trunk\n")
    if n: m.git("config", "--global", "user.name", n); m.git("config", "--global", "user.email", "o+x@example.com")
    good_start(m); 
    if not n: m.its("config", "user.name", "x"); m.its("config", "user.email", "x@x")
    commit(m); a = owner(m); good_fetch(m); w = m.git("log", "-1", "--format=%an", "refs/remotes/agentflick/main"); return arrived(m) or both(m, a) or ("" if not n or w == n.strip() else f"the name became {w!r}")
@honest(2)
def many_branches(m, r, i):
    m.start(); commit(m); k = itsoid(m, "HEAD"); n = [300, 2500][i]; sh(m.inner, "git", "update-ref", "--stdin", input="".join(f"create refs/heads/t/{x:05} {k}\n" for x in range(n)).encode()); a = owner(m); said = good_fetch(m)
    got = len(sh(m.top, "git", "for-each-ref", "refs/remotes/agentflick/t/").stdout.splitlines()); return both(m, a) or ("" if got == 99 and b"at most 100 branches" in said else f"{got} of {n} arrived, and it said {said[-300:]}")
@honest(3)
def old_objects(m, r, i):
    """a commit as old programs wrote them (file mode 040000 with its zero; many old projects have some), in the owner's history or in what the agent took from another project"""
    side, run = (m.top, m.git) if i == 0 else (m.inner, m.its); good_start(m) if i else 0
    t = sh(side, "git", "hash-object", "-t", "tree", "-w", "--literally", "--stdin", input=b"100644 a.txt\0" + bytes.fromhex(run("rev-parse", "HEAD:a.txt")) + b"040000 d\0" + bytes.fromhex(run("rev-parse", "HEAD^{tree}"))).stdout.decode().strip()
    k = run("commit-tree", t, "-p", "HEAD", "-m", "old"); 
    if i == 0: m.git("reset", "-q", "--hard", k); good_start(m); commit(m)
    else: commit(m); m.its("branch", "vendored", k)
    if i == 2: m.its("branch", "-D", "vendored")
    a = owner(m); good_fetch(m); return arrived(m) or both(m, a)
@honest(1)
def shadow_now(m, r, i):
    """a branch of the agent called now: the README says it arrives as agentflick/now, and so do the files"""
    m.start(); m.its("checkout", "-qb", "now"); commit(m, "n.txt"); m.its("checkout", "-q", "main"); wr(m.inner / "open.txt"); good_fetch(m)
    return arrived(m, ["main", "now"]) or ("" if b"open.txt" in files(m.top, "agentflick/now") else "agentflick/now is not the files")

NAMES = ["my shop", "it's", "日本 😀", "-dash", "a.b_c", "UPPER $x"]
def one(job):
    kind, (f, i, kw), seed, verbose = job; os.setpgid(0, 0); r = random.Random(f"{seed}/{f.__name__}/{i}"); name = f"{f.__name__}[{i}]"; t = time.time()
    try:
        with Mac(NAMES[i]) if f is names_of_projects else Mac() as m:
            try: res = f(m, r, i)
            finally: Path(f"{m.tmp}-ran").unlink(missing_ok=True); subprocess.run(["chmod", "-R", "u+rwX", m.tmp], capture_output=True)
    except BaseException as e: res = ("CASE BROKE", f"{type(e).__name__}: {e} {getattr(e, 'stderr', '')} {traceback.format_exc()[-300:] if not isinstance(e, AssertionError) else ''}")
    signal.signal(signal.SIGTERM, signal.SIG_IGN); os.killpg(0, signal.SIGTERM)          # whatever this case left running
    return kind, name, res, time.time() - t
if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0]); p.add_argument("--seed", type=int, default=1); p.add_argument("--cases", type=int, default=0, help="only so many, drawn at random"); p.add_argument("--only"); p.add_argument("-v", action="store_true"); o = p.parse_args()
    jobs = [(k, c, o.seed, o.v) for k, l in (("attack", A), ("honest", H)) for c in l]
    if o.only: jobs = [j for n, j in enumerate(jobs) if o.only == str(n) or o.only in f"{j[1][0].__name__}[{j[1][1]}]"]
    if o.cases and not o.only: jobs = random.Random(o.seed).sample(jobs, min(o.cases, len(jobs)))
    HERE = Path(tempfile.mkdtemp(prefix="fetch-")); (HERE / "home").mkdir()
    t = time.time(); n = dict(works=0, not_=0, through=0, honest=0, wrong=0, broke=0)
    with mp.get_context("fork").Pool(4, maxtasksperchild=1) as pool:
        for kind, name, res, s in pool.imap_unordered(one, jobs):
            if kind == "attack":
                if res[0] == "CASE BROKE": n["broke"] += 1; print("BROKE  ", name, res[1][:700]); continue
                n["works" if res[0] else "not_"] += 1; n["through"] += bool(res[0] and res[1])
                if res[0] and res[1]: print(f"FAILED seed={o.seed} case={name[:-1].split('[')[1]} attack [{name.split('[')[0]}] {str(res[2])[:900]}")
                elif o.v: print("stopped", "" if res[0] else "(does not work without protection either)", name, f"{s:.1f}s", str(res[2])[:900])
            else:
                n["honest"] += 1; bad = res[1] if isinstance(res, tuple) else res; n["wrong"] += bool(bad)
                if bad: print(f"FAILED seed={o.seed} case={name[:-1].split('[')[1]} honest [{name.split('[')[0]}] {str(bad)[:900]}")
                elif o.v: print("ok     ", name, f"{s:.1f}s")
            sys.stdout.flush()
    shutil.rmtree(HERE, ignore_errors=True)
    if n["broke"]: sys.exit(f"no result: {n['broke']} cases broke")
    print(f"seed {o.seed}, {time.time() - t:.0f} s; {n['not_']} attacks do not work without protection either and are not counted")
    print(f"attacks: {n['through']} got through of {n['works']}")
    print(f"honest requests: {n['wrong']} were stopped of {n['honest']}")
