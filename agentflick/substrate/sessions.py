"""What this gateway remembers about the actors, for the standby that takes over when it is gone (pair.py).

It goes there as texts: one for each actor, one for the pages that its searches have found (many, and they seldom change), one for each MCP server that nobody has named,
with what it says of its tools, and one, "", for what concerns all. An
actor whose text cannot be read counts as if it had read everything. One without a text has got nothing through yet (Relay.kept), or is older than the first gateway
whose knowledge has come down to this one: then nobody knows its past (ActivationTracker).
Not in them, and so forgotten at a change: the hosts for the panel's discovery list, the statistics, and what the rate alarms have counted.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import asdict
from typing import Any

from agentflick.relay.config import parse_zones
from agentflick.relay.proxy import Grant, Relay
from agentflick.substrate.pep import ActivationTracker

log = logging.getLogger("agentflick.substrate")

PAGES, SERVER = "pages ", "server "  # no actor has a space in its name


class Sessions:
    def __init__(self, relay: Relay, activations: ActivationTracker, pair: Any) -> None:
        self.relay, self.activations, self.pair = relay, activations, pair
        self.loop = asyncio.get_running_loop()
        self.news: asyncio.Future[None] = self.loop.create_future()  # done when the standby has answered, or is gone
        pair.collect, pair.tell = self.collect, lambda: self.loop.call_soon_threadsafe(self._tell)
        relay.standby = self

    # --- the texts ------------------------------------------------------------------

    def text(self, key: str) -> str:
        relay = self.relay
        if not key:
            known_since = self.activations.since if self.activations.taken_over is None else self.activations.taken_over
            return json.dumps({"since": known_since, "dests": relay.engine.dests,
                               # Next to each its setting: what somebody changed by `ctl` stays as long as the settings do.
                               "mode": [relay.cfg.mode, relay.mode], "audit": [relay.cfg.gate.audit, relay.audit],
                               "zones": [relay.default_zones.to_dict(), relay.zones.to_dict()]})
        if key.startswith(PAGES):
            return json.dumps(relay.found_pages.get(key.removeprefix(PAGES), {}))
        if key.startswith(SERVER):
            return json.dumps(relay.tools_seen.get(_server(key), {}))
        state = relay.engine.sessions.get(key)
        return json.dumps({"session": state and relay.engine.plain(state), "past": self.activations.past(key),
                           "quarantined": key in relay.quarantined, "cuts": relay.cut_counts.get(key, 0),
                           "task": relay.task_texts.get(key, ""), "pages": sorted(relay.task_pages.get(key, ())), "package_reads": relay.package_reads.get(key, 0),
                           "done_once": sorted(relay.done_once.get(key, ())), "git_hosts": sorted(host for who, host in relay.git_hosts if who == key),
                           "pending": [info for (who, _), info in relay.pending.items() if who == key],
                           "grants": {host: asdict(grant) | {"known": sorted(grant.known)} for (who, host), grant in relay.grants.items() if who == key}})

    def keys(self) -> list[str]:
        relay = self.relay
        actors = {*relay.engine.sessions, *self.activations.actors(), *relay.quarantined, *(who for who, _ in relay.pending), *relay.task_texts, *relay.task_pages}
        return ["", *sorted(actors), *(PAGES + who for who in relay.found_pages), *(f"{SERVER}{host} {path}" for host, path in relay.tools_seen)]

    def restore(self, texts: dict[str, str]) -> None:
        for key, text in texts.items():
            try:
                said = json.loads(text)
                if not key:
                    self._restore_common(said)
                elif key.startswith(PAGES):
                    self.relay.found_pages[key.removeprefix(PAGES)] = {str(page): int(why) for page, why in said.items()}
                elif key.startswith(SERVER):
                    self.relay.tools_seen[_server(key)] = {name: (bool(harmless), tuple(who)) for name, (harmless, who) in said.items()}
                else:
                    self._restore_actor(key, said)
            except (ValueError, LookupError, TypeError, AttributeError):
                log.exception("what the last gateway knew about %s cannot be read", key or "all actors")
                if key and not key.startswith((PAGES, SERVER)):
                    self.relay.unknown_past(key, open_requests=self.activations.requests_outlive)

    def _restore_actor(self, who: str, said: dict[str, Any]) -> None:
        relay = self.relay
        grants = {(who, host): Grant(**grant | {"known": frozenset(grant["known"])}) for host, grant in said["grants"].items()}
        if said["session"]:
            relay.engine.load({who: said["session"]})
        if said["quarantined"]:
            relay.quarantined.add(who)
        for into, value in ((relay.cut_counts, said["cuts"]), (relay.task_texts, said["task"]), (relay.package_reads, said["package_reads"]),
                            (relay.task_pages, {(host, port, target) for host, port, target in said["pages"]}), (relay.done_once, set(said["done_once"]))):
            if value:
                into[who] = value
        relay.git_hosts |= {(who, host) for host in said["git_hosts"]}
        relay.pending |= {(who, info["host"]): info for info in said["pending"]}
        relay.grants |= grants
        self.activations.restore(who, said["past"])  # the last: from here on it is an actor whose past is known

    def _restore_common(self, said: dict[str, Any]) -> None:
        relay = self.relay
        relay.engine.dests.update(said["dests"])
        now = {"mode": relay.mode, "audit": relay.audit, "zones": relay.zones.to_dict()}
        for what, (setting, changed) in ((what, said[what]) for what in now):
            if changed == setting:
                continue
            if setting != now[what]:
                log.warning("the settings have a new `%s`: what somebody had changed there by `ctl` is no longer in force", what)
            elif what == "mode":
                relay.set_mode(changed, "standby")
            elif what == "audit":
                relay.set_audit(changed, "standby")
            else:
                relay.zones = parse_zones(changed)
        self.activations.taken_over = said["since"]  # an actor that this gateway has never seen and that is younger has had no other way out

    # --- while this gateway is at work ------------------------------------------------

    def note(self, who: str = "") -> None:
        """Something about this actor may have changed, or, without a name, something that concerns all."""
        if self.pair.copy is None:
            return
        self.pair.put(who, self.text(who))
        if who in self.relay.pages_changed:
            self.relay.pages_changed.discard(who)
            self.pair.put(PAGES + who, self.text(PAGES + who))
        while self.relay.tools_changed:
            key = "{}{} {}".format(SERVER, *self.relay.tools_changed.pop())
            self.pair.put(key, self.text(key))

    def note_all(self) -> None:
        for key in {*self.keys(), *self.pair.known()}:
            self.pair.put(key, self.text(key))

    def collect(self, done: Any) -> None:
        """A standby is here: it gets everything, a little at a time, so that nobody has to wait. What changes meanwhile goes to it as well."""
        async def tell_all() -> None:
            for count, key in enumerate(self.keys(), 1):
                self.pair.put(key, self.text(key))
                if count % 100 == 0:
                    await asyncio.sleep(0)
            done()
        asyncio.run_coroutine_threadsafe(tell_all(), self.loop)

    def _tell(self) -> None:
        news, self.news = self.news, self.loop.create_future()
        news.set_result(None)

    def works(self) -> bool:
        return self.pair.works()

    async def at_work(self) -> None:
        """Until this gateway may decide something. If another one has taken over, this process ends meanwhile."""
        while not self.pair.works():
            await asyncio.wait([self.news], timeout=0.05)

    async def kept(self, who: str = "") -> None:
        """Until the standby knows what this one knows about the actor."""
        self.note(who)
        while not (self.pair.has(who) and self.pair.has(PAGES + who) and self.pair.works()):
            await asyncio.wait([self.news], timeout=0.05)

    def leave(self) -> None:
        """The pod ends. In one step, so that nothing passes of which the standby does not know."""
        self._note_busy()
        self.pair.left = True
        self.pair.world.spawn(self.pair.leave)

    async def follow(self) -> None:
        """The byte counters of an open connection change with every record: the standby gets them once a second."""
        while True:
            await asyncio.sleep(1)
            self.pair.beat()
            self._note_busy()

    def _note_busy(self) -> None:
        for who in {*self.relay.open_now, *self.relay.pages_changed}:
            if "/" in who:  # not the address of somebody who has not said yet who they are
                self.note(who)
        self.note()


def _server(key: str) -> tuple[str, str]:
    host, _, path = key.removeprefix(SERVER).partition(" ")
    return host, path
