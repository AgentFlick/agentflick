"""Two gateways: one is at work, the other knows all that it knows and takes over when it is gone.

Two at work at once would be worse than none: each would judge an actor without knowing what that has read through the other. Who is at work is written in a Lease object
of Kubernetes, in which nobody can write without having seen its last state (kube.Lease):

    holder   the process at work, "<pod>/<random>", and where the other one finds it
    copy     the process that knows all that the holder knows, and the number of the connection over which it was told, or nobody

1. Before the holder lets something leave, the copy knows what that means (Sessions.kept).
2. The holder stops PROMISE seconds after it has sent the last message that the copy has answered. To go on without a copy it first strikes that out of the Lease.
3. The copy takes over SILENCE seconds after its last answer, and only while the Lease names it and this holder. SILENCE is longer than PROMISE.
4. A process that knows nothing begins only where nobody can still run: the Lease is empty, or names processes of pods that are no more, or earlier ones of its own pod. (A
   StatefulSet never runs two pods of one name, and a pod stays in Kubernetes' list until its processes have ended.) For it every actor older than itself has a past that
   nobody knows (ActivationTracker).

No time is compared with another machine's, and nothing has to be renewed: while Kubernetes' API does not answer, the gateway at work goes on. A holder that does not find its
name in the Lease ends its process, and with it every connection.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import logging
import math
import os
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509

from agentflick.substrate.ateapi_client import _split_bundle
from agentflick.substrate.kube import Names
from agentflick.substrate.passer import split_address

log = logging.getLogger("agentflick.substrate.pair")

BEAT, PROMISE, SILENCE = 1.0, 3.0, 5.0  # seconds; a new connection waits up to 10 for its gateway (atunnel)
LOOK = 10.0     # how often the one at work looks whether the Lease still names it
STUCK = 3       # after so many looks without a sign of life the event loop will not go on. Not a time: a machine that slept wakes all threads at once
PIECE = 1 << 20  # characters in one message, if there is more than one text
MESSAGE_MAX = 64 << 20


class World:
    """What Pair needs of the machine and the network. Its test has another one, where messages are late or lost and a process can stop anywhere."""

    clock, sleep, Condition = staticmethod(time.monotonic), staticmethod(time.sleep), threading.Condition

    def __init__(self, address: str, bundle: str, ca: str) -> None:
        self.address, self.bundle, self.ca = split_address(address), bundle, ca

    def spawn(self, work: Callable[..., Any], *args: Any) -> None:
        threading.Thread(target=work, args=args, daemon=True).start()

    def end(self, why: str, code: int = 1) -> None:
        """At once, and with every connection. Kubernetes starts the container again."""
        log.critical("%s: this process ends", why)
        logging.shutdown()
        os._exit(code)

    def call(self, address: str) -> Link:
        return self._trusted(ssl.PROTOCOL_TLS_CLIENT, socket.create_connection(split_address(address), PROMISE))

    def callers(self) -> Iterator[Callable[[], Link]]:
        server = socket.create_server(self.address, family=socket.AF_INET6 if ":" in self.address[0] else socket.AF_INET)
        while True:
            try:
                sock, _ = server.accept()
            except OSError as exc:  # no file left, for example
                log.error("cannot take a connection of the standby: %s", exc)
                time.sleep(1)
                continue
            yield lambda sock=sock: self._trusted(ssl.PROTOCOL_TLS_SERVER, sock)

    def _trusted(self, side: int, sock: socket.socket) -> Link:
        """TLS with the certificate of this pod's service account, and only with a pod of the same account."""
        try:
            sock.settimeout(PROMISE)
            tls = ssl.SSLContext(side)
            tls.minimum_version = ssl.TLSVersion.TLSv1_3
            tls.check_hostname, tls.verify_mode = False, ssl.CERT_REQUIRED  # it names an account, not a host: compared below
            tls.load_cert_chain(self.bundle)
            tls.load_verify_locations(self.ca)
            conn = tls.wrap_socket(sock, server_side=side == ssl.PROTOCOL_TLS_SERVER)
            mine = account_of(x509.load_pem_x509_certificates(_split_bundle(Path(self.bundle).read_bytes())[1])[0])
            theirs = account_of(x509.load_der_x509_certificate(conn.getpeercert(binary_form=True) or b""))
            if not mine or mine != theirs:
                raise OSError(f"{theirs} is not {mine}")
            return Link(conn)
        except ValueError as exc:
            sock.close()
            raise OSError(f"a certificate cannot be read: {exc}") from exc
        except BaseException:
            sock.close()
            raise


def account_of(cert: x509.Certificate) -> list[str]:
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        return []


class Link:
    """Messages over a connection: the length in four bytes, then JSON."""

    def __init__(self, sock: Any) -> None:
        self.sock = sock

    def send(self, message: dict[str, Any]) -> None:
        body = json.dumps(message).encode()
        self.sock.sendall(len(body).to_bytes(4) + body)

    def receive(self, timeout: float) -> dict[str, Any]:
        self.sock.settimeout(timeout)
        size = int.from_bytes(self._exactly(4))
        if size > MESSAGE_MAX:
            raise OSError(f"a message of {size} bytes")
        try:
            return json.loads(self._exactly(size))
        except ValueError as exc:
            raise OSError(f"not a message: {exc}") from exc

    def _exactly(self, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            if not (part := self.sock.recv(min(size - len(data), 1 << 20))):
                raise OSError("the other gateway has hung up")
            data += part
        return bytes(data)

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


@dataclass
class Copy:
    """What the one at work knows about its standby."""

    who: str
    door: str = ""  # where it takes connections
    waiting: dict[str, str] = field(default_factory=dict)  # texts that it does not have yet
    flying: dict[str, str] = field(default_factory=dict)   # those in the message that it has not answered yet
    sent: dict[str, int] = field(default_factory=dict)     # hash of the last text of each
    complete: bool = False  # `waiting` has got everything there was when it came
    counts: bool = False    # it had everything once: from now on nothing leaves before it knows
    named: bool = False     # in the Lease
    naming: bool = False    # a write to the Lease that names it may be on its way
    gone: bool = False


class Pair:
    """The protocol, in threads of its own: a busy event loop must not look like a gateway that is gone."""

    def __init__(self, me: str, address: str, door: str, lease: Any, world: Any) -> None:
        self.me, self.address, self.door, self.lease, self.world = me, address, door, lease, world  # `address`: for the other gateway, `door`: for the actors
        self.there: str | None = None       # the address of the one at work, if that is another one. None: nobody knows at the moment
        self.door_there: str | None = None  # and its door
        self.in_step = False                # this process knows all that the one at work knows, and the Lease says so: it may take over
        self.until = -math.inf         # when it has to stop working
        self.left = False
        self.copy: Copy | None = None
        self.changed = world.Condition()
        self.collect: Callable[[Callable[[], None]], None] = lambda done: done()  # puts every text, then calls done()
        self.tell: Callable[[], None] = lambda: None                              # something has changed that works() or has() look at
        self.answer: Callable[[str], dict[str, Any]] = lambda line: {"ok": False, "error": "not yet"}  # to a command that reached the standby
        self.carry_on: Callable[[str], None] = lambda door: None  # instead of an end: passes what comes here on to that door
        self._silent, self._calls = 0, itertools.count(1)

    # --- before its turn --------------------------------------------------------------

    def wait(self) -> dict[str, str] | None:
        """Returns when this process is the one at work, with what it knows of the time before. None: nothing."""
        said = ""
        while True:
            try:
                now = self.lease.read()
                if self._over(now.holder) and self._over(now.copy):
                    if self.lease.write(now, self.me, self.address, ""):
                        return self._begin(None)
                elif now.copy and self._over(now.copy):
                    self.lease.write(now, now.holder, now.address, "")
                elif self._over(now.holder):
                    said = self._say(said, f"{now.copy} knows everything and has to take over. {self._help(now.copy)}")
                elif (texts := self._follow(now)) is not None:
                    return self._begin(texts)
                else:
                    said = self._say(said, f"{now.holder} is the one at work, but this gateway has lost it, or cannot reach it. {self._help(now.holder)}")
            except OSError as exc:
                said = self._say(said, str(exc))
            self.world.sleep(BEAT)

    def _over(self, who: str) -> bool:
        """Nobody, or an earlier process of this pod: that has ended, or this one would not run. Or its pod is no more."""
        return not who or who.partition("/")[0] == self.me.partition("/")[0] or self.lease.gone(who)

    @staticmethod
    def _help(who: str) -> str:
        return f"Only if its node will never come back: kubectl delete pod {who.partition('/')[0]} --force"

    @staticmethod
    def _say(before: str, now: str) -> str:
        if now != before:
            log.warning("%s", now)
        return now

    def _begin(self, texts: dict[str, str] | None) -> dict[str, str] | None:
        self.until = math.inf
        log.info("%s is at work now, %s", self.me, "and knows nothing of the time before" if texts is None else f"with {len(texts)} texts from the last one")
        return texts

    def _follow(self, names: Names) -> dict[str, str] | None:
        """Keeps up with the one at work until that is gone. Returns what it knew if this process takes over, or None."""
        texts: dict[str, str] = {}
        holder, heard = names.holder, -math.inf
        me = f"{self.me}/{next(self._calls)}"  # what an earlier connection has told is forgotten, and the Lease may still name that one
        try:
            link = self.world.call(names.address)
            try:
                link.send({"copy": me, "door": self.door})
                ends = False
                while not ends:
                    message = link.receive(SILENCE)
                    heard, holder, ends = self.world.clock(), message["from"], message["ends"]
                    texts.update(message["texts"])
                    self.in_step, self.there, self.door_there = message["named"], names.address, message["door"]
                    link.send({"got": len(message["texts"])})
                heard = -math.inf  # it has stopped already
            finally:
                link.close()
        except (OSError, KeyError) as exc:
            log.info("%s does not answer: %r", names.holder, exc)
        finally:
            self.there, self.door_there = None, None  # but still `in_step`: as long as the Lease names it, the other one cannot go on alone, and who comes now waits here
        while True:
            try:
                now = self.lease.read()
                if now.holder == self.me:  # the last write counted, only its answer was lost
                    return texts
                if (now.holder, now.copy) != (holder, me):
                    self.in_step = False
                    return None
                if self.world.clock() >= heard + SILENCE and self.lease.write(now, self.me, self.address, ""):
                    self.world.spawn(self.lease.not_ready, holder)
                    return texts
            except OSError as exc:
                log.warning("cannot take over yet: %s", exc)
            self.world.sleep(BEAT / 4)

    # --- at work ------------------------------------------------------------------------

    def lead(self) -> None:
        self.beat()
        self.world.spawn(self._listen)
        self.world.spawn(self._watch)

    def works(self) -> bool:
        return not self.left and self.world.clock() < self.until

    def has(self, key: str) -> bool:
        """Whether the standby knows the last text put() for this key; without one there is nothing to wait for."""
        with self.changed:
            copy = self.copy
            return copy is None or not copy.counts or key not in copy.waiting and key not in copy.flying

    def put(self, key: str, text: str) -> None:
        with self.changed:
            if (copy := self.copy) is not None and copy.sent.get(key) != hash(text):
                copy.sent[key], copy.waiting[key] = hash(text), text
                self.changed.notify_all()

    def known(self) -> list[str]:
        with self.changed:
            return [] if self.copy is None else list(self.copy.sent)

    def beat(self) -> None:
        """The event loop is alive."""
        self._silent = 0

    def _listen(self) -> None:
        for take in self.world.callers():
            self.world.spawn(self._serve, take)

    def _serve(self, take: Callable[[], Link]) -> None:
        link = None
        try:
            link = take()
            hello = link.receive(PROMISE)
            if "copy" in hello:
                self._feed(link, str(hello["copy"]), str(hello["door"]))
            else:
                link.send(self.answer(str(hello["ctl"])))
        except (OSError, KeyError) as exc:
            log.info("a connection of the standby: %r", exc)
        finally:
            if link is not None:
                link.close()

    def _feed(self, link: Link, who: str, door: str) -> None:
        """Tells the standby everything, for as long as it answers."""
        copy = Copy(who, door)
        with self.changed:
            if self.copy is not None or self.left:
                return  # it comes again
            self.copy = copy

        def done() -> None:
            with self.changed:
                copy.complete = True
                self.changed.notify_all()

        try:
            self.collect(done)
            ends = False
            while not ends:
                with self.changed:
                    self.changed.wait_for(lambda: copy.waiting or self.left, BEAT)
                    size = 0
                    while copy.waiting and size < PIECE:
                        key, copy.flying[key] = copy.waiting.popitem()
                        size += len(copy.flying[key])
                    ends = self.left and copy.named and not copy.waiting
                sent = self.world.clock()
                link.send({"from": self.me, "door": self.door, "texts": copy.flying, "named": copy.named, "ends": ends})
                link.receive(PROMISE)
                with self.changed:
                    copy.flying = {}
                    if copy.complete and not copy.waiting and not copy.counts:
                        copy.counts = True
                        self.until = sent + PROMISE  # before the Lease can name it
                        self.world.spawn(self._name, copy)
                    elif copy.counts:
                        self.until = sent + PROMISE
                self.tell()
                if self.left and not copy.counts:
                    return  # it does not know enough to be of use
        finally:
            link.close()
            self._alone(copy)

    def _mine(self) -> Names:
        """The Lease as it is now, if it still names this process. Any other name, or none, means that others may have been at work since: they know things that this one does not."""
        now = self.lease.read()
        if now.holder != self.me:
            self.world.end(f"the Lease names {now.holder or 'nobody'}")
        return now

    def _name(self, copy: Copy) -> None:
        """Writes the standby into the Lease: from then on it may take over."""
        while not copy.named:
            with self.changed:
                if copy.gone:
                    return
                copy.naming = True
            try:
                copy.named = self.lease.write(self._mine(), self.me, self.address, copy.who)
                if copy.named:
                    log.info("%s knows everything and stands by", copy.who)
            except OSError as exc:
                log.warning("cannot name the standby yet: %s", exc)
            finally:
                with self.changed:
                    copy.naming = False
                    self.changed.notify_all()
            if not copy.named:
                self.world.sleep(BEAT)

    def _alone(self, copy: Copy) -> None:
        """The standby is gone, or too slow. Struck out of the Lease it cannot take over any more, and this gateway may go on without it. A write of _name() that is still on
        its way comes too late after this one."""
        with self.changed:
            copy.gone = True
            self.changed.wait_for(lambda: not copy.naming)
            if self.left:
                self.changed.notify_all()
                return
        while copy.counts:
            try:
                if self.lease.write(self._mine(), self.me, self.address, ""):
                    log.warning("%s does not stand by any more", copy.who)
                    self.world.spawn(self.lease.not_ready, copy.who)
                    break
            except OSError as exc:
                log.warning("cannot go on without the standby yet: %s", exc)
            self.world.sleep(BEAT / 2)
        with self.changed:
            self.copy, self.until = None, math.inf
        self.tell()

    def _watch(self) -> None:
        """Somebody may have deleted the Lease, and another process begun."""
        while not self.left:
            self.world.sleep(LOOK)
            self._silent += 1
            if self._silent > STUCK:
                self.world.end("the event loop does not go on")
            with contextlib.suppress(OSError):
                self._mine()

    def leave(self) -> None:
        """This pod ends, and nothing passes here from now on. The standby goes on at once."""
        with self.changed:
            self.left = True
            copy = self.copy
            self.changed.notify_all()
            if copy is not None and copy.counts:
                self.changed.wait_for(lambda: copy.gone, SILENCE)
        if copy is not None and copy.named:
            with contextlib.suppress(OSError):
                self.carry_on(copy.door)
        else:
            with contextlib.suppress(OSError):
                self.lease.write(self._mine(), "", "", "")
        self.world.end("the pod ends", 0)
