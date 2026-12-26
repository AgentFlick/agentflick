"""What passes to a `read_only` host in the body of a `git fetch`."""

from __future__ import annotations

import gzip
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agentflick.relay.git_door import MAX_BODY, MAX_LINES, asks_git

ID = b"0123456789abcdef0123456789abcdef01234567"


def pkt(*lines: bytes) -> bytes:
    return b"".join(line if line in (b"0000", b"0001", b"0002") else b"%04x%s" % (len(line) + 4, line) for line in lines)


@pytest.mark.parametrize("sent, written", [
    ([b"0000"], [b"0000"]),                                                          # what git tries first, before a long question
    ([b"command=ls-refs\n", b"agent=git/2.54.0-SECRET", b"session-id=SECRET", b"object-format=sha1", b"0001", b"peel\n", b"symrefs\n", b"unborn\n",
      b"ref-prefix refs/heads/\n", b"ref-prefix HEAD\n", b"0000"],
     [b"command=ls-refs\n", b"object-format=sha1", b"0001", b"peel\n", b"symrefs\n", b"unborn\n", b"ref-prefix refs/heads/\n", b"ref-prefix HEAD\n", b"0000"]),
    ([b"command=fetch", b"0001", b"thin-pack", b"deepen 2147483647", b"filter blob:limit=1k", b"shallow " + ID, b"want " + ID + b"\n", b"have " + ID + b"\n", b"done\n", b"0000"], None),
    ([b"want " + ID + b" multi_ack_detailed side-band-64k ofs-delta agent=git/2.0 (SECRET x) session-id=SECRET filter\n", b"want " + ID + b"\n", b"0000", b"have " + ID + b"\n", b"done\n"],
     [b"want " + ID + b" multi_ack_detailed side-band-64k ofs-delta filter\n", b"want " + ID + b"\n", b"0000", b"have " + ID + b"\n", b"done\n"]),
])
def test_what_git_asks_for_passes_without_what_the_client_says_of_itself(sent, written):
    assert asks_git(pkt(*sent)) == pkt(*(written or sent)) == asks_git(gzip.compress(pkt(*sent)), zipped=True)


@pytest.mark.parametrize("body", [
    b"SECRET free text", b"0000SECRET", pkt(b"command=fetch", b"0001", b"done\n", b"0000") + b"SECRET", pkt(b"command=SECRET\n", b"0000"), pkt(b"comment SECRET\n"),
    pkt(b"have SECRET\n"), pkt(b"want " + ID + b"SECRET\n"), pkt(b"done\nSECRET\n"), pkt(b"ref-prefix refs/heads/a SECRET\n"), pkt(b"filter SECRET text\n"),
    pkt(b"want " + ID)[:-1], b"0004", b"0003", b"-004done", b"00 4done", b"+009done\n", b"000", pkt(b"\n"),
])
def test_anything_else_does_not(body):
    assert asks_git(body) is None


def test_a_large_question_passes_and_one_that_is_mostly_nothing_does_not():
    """32 KB unpacked to 8 million empty lines: 1.1 GB, and 10 s in which nobody else could ask."""
    many = pkt(b"0001", *[b"want %040x\n" % n for n in range(200_000)], b"done\n", b"0000")  # every branch, tag and pull request of a very large project
    names = pkt(*[b"ref-prefix refs/heads/%d\n" % n for n in range(65_536)])                  # no git server takes more
    assert asks_git(many) == many and asks_git(names) == names
    assert asks_git(b"0000" * (MAX_LINES + 1)) is asks_git(b"0008done" * (MAX_LINES + 1)) is None


@pytest.mark.parametrize("zipped", [b"0000", gzip.compress(b"0000")[:-1], gzip.compress(b"0000") + b"SECRET", gzip.compress(b"0000" * (MAX_BODY // 4 + 1))],
                         ids=["not zipped", "cut off", "text behind it", "too much"])
def test_what_cannot_be_unpacked_does_not_pass(zipped):
    assert asks_git(zipped, zipped=True) is None


@pytest.mark.parametrize("protocol", ["2", "0"])
def test_the_real_git_gets_everything_it_asks_for(tmp_path, protocol):
    """Clones and fetches of every kind from a server that only sees what passed the gateway's look at the question."""
    def git(*args, at=tmp_path, **kw):
        own = "user.name=a", "user.email=a@b.c", f"protocol.version={protocol}", "gc.auto=0", "maintenance.auto=false"  # git tidies up behind a commit, and the next one may not find HEAD then
        return subprocess.run([shutil.which("git"), *(x for setting in own for x in ("-c", setting)), *args], cwd=at, check=True, stdout=subprocess.PIPE, **kw).stdout
    far, refused = tmp_path / "far", []
    git("init", "-qb", "main", str(far))
    for i in range(60):
        git("commit", "-q", "--allow-empty", "-m", str(i), at=far)
    (far / "a").write_text("x")
    git("add", "a", at=far)
    git("commit", "-qm", "a file", at=far)
    git("tag", "-am", "x", "v1", at=far)
    for may in ("allowFilter", "allowAnySHA1InWant"):                                # as GitHub does
        git("config", f"uploadpack.{may}", "true", at=far)

    class Server(BaseHTTPRequestHandler):
        def answer(self, *args, body=b"", first=b""):
            out = subprocess.run(["git", "upload-pack", "--stateless-rpc", *args, str(far)], input=body, stdout=subprocess.PIPE,
                                 env={"PATH": "/usr/bin:/bin:/opt/homebrew/bin", "GIT_PROTOCOL": self.headers.get("Git-Protocol", "")}).stdout
            self.send_response(200)
            self.send_header("Content-Type", f"application/x-git-upload-pack-{'advertisement' if args else 'result'}")
            self.end_headers()
            self.wfile.write(first + out)

        def do_GET(self):
            self.answer("--advertise-refs", first=b"001e# service=git-upload-pack\n0000")

        def do_POST(self):
            sent = self.rfile.read(int(self.headers["Content-Length"]))
            body = asks_git(sent, zipped=self.headers.get("Content-Encoding") == "gzip")
            refused.extend([sent] if body is None else [])
            self.answer(body=body or b"")

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/o/r.git"
        git("clone", "-q", url, "whole")
        git("clone", "-q", "--depth", "1", "--branch", "main", url, "shallow")
        git("fetch", "-q", "--deepen", "3", at=tmp_path / "shallow")
        git("fetch", "-q", "--unshallow", at=tmp_path / "shallow")
        git("clone", "-q", "--shallow-since", "2020-01-01", url, "since")
        git("clone", "-q", "--filter=blob:none", "--no-checkout", url, "lazy")
        git("checkout", "-q", "main", at=tmp_path / "lazy")                          # fetches the file now
        for i in range(40):
            git("commit", "-q", "--allow-empty", "-m", f"mine {i}", at=tmp_path / "whole")
        git("commit", "-q", "--allow-empty", "-m", "new", at=far)
        git("fetch", "-q", "origin", "main:refs/remotes/x/main", "refs/tags/v1", at=tmp_path / "whole")  # says what it has, and that is long enough to be packed
    finally:
        server.shutdown()
        server.server_close()
    assert not refused
    here = git("rev-parse", "HEAD", at=far)
    assert git("rev-parse", "x/main", at=tmp_path / "whole") == here
    assert git("rev-list", "--count", "HEAD", at=tmp_path / "shallow") == b"61\n" and (tmp_path / "lazy" / "a").read_text() == "x"
