"""What waits for a person, as objects of Kubernetes (deploy/substrate/approvals.yaml): whoever has the right to answers there, and the API server itself writes who it was.

The relay's list of what waits is the truth, and the objects follow it. A cluster without them loses nothing: `ctl approve` works as before.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from collections import Counter
from typing import Any

from agentflick.inference.engine import UNDECLARED
from agentflick.relay.ctl import answer
from agentflick.relay.proxy import Relay
from agentflick.substrate.kube import Kube, KubeError

log = logging.getLogger("agentflick.substrate.questions")

VERSION = "agentflick.dev/v1alpha1"
EVERY, MISSING = 2.0, 60.0  # seconds between two looks, and between two while the cluster has no such objects
MOST, NEW = 200, 20         # questions in all, and new ones in one look. The rest waits here, and `ctl config` shows it


class Questions:
    def __init__(self, relay: Relay, kube: Kube, namespace: str) -> None:
        self.relay, self.kube, self.path = relay, kube, f"/apis/{VERSION}/namespaces/{namespace}/questions"
        self.some = True  # there may be objects, of this gateway or of the one before

    async def follow(self) -> None:
        trouble = ""
        while True:
            wait = EVERY
            try:
                await self.look()
                trouble = ""
            except Exception as exc:  # what goes wrong here must not end it
                if isinstance(exc, KubeError) and exc.status in (403, 404):
                    exc, wait = KubeError(exc.status, "it has no questions.agentflick.dev, or this gateway no right to them, so only `ctl approve` gives a yes, and nobody "
                                          "checks the name of who gave it. deploy/substrate/approvals.yaml"), MISSING
                if str(exc) != trouble:
                    log.warning("%s", exc, exc_info=not isinstance(exc, KubeError))
                trouble = str(exc)
            await asyncio.sleep(wait)

    async def look(self) -> None:
        if self.relay.standby is not None and not self.relay.standby.works() or not self.some and not self._wanted():
            return
        there = {item["metadata"]["name"]: item for item in (await self._call("GET", self.path))["items"]}
        wanted = self._wanted()
        for name, item in there.items():
            if item["metadata"].get("deletionTimestamp"):
                continue  # its answer has counted already. Somebody's finalizer keeps the object
            if item.get("answer") or name not in wanted:
                await self._take(item, wanted.get(name))
        for name in [name for name in wanted if name not in there][:NEW]:
            await self._ask(name, wanted[name])
        self.some = bool(there or wanted)

    async def _call(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
        return await asyncio.to_thread(self.kube.call, method, path, body)

    def _wanted(self) -> dict[str, dict[str, Any]]:
        """What waits, by the name of its object. The first question of each agent comes before the second of any: one agent can ask twenty."""
        count: Counter[str] = Counter()
        ranked = []
        for info in self.relay.waiting():
            count[info["session"]] += 1
            ranked.append((count[info["session"]], info))
        return {_name(info): info for _, info in sorted(ranked, key=lambda r: r[0])[:MOST]}

    async def _ask(self, name: str, info: dict[str, Any]) -> None:
        made = await self._call("POST", self.path, {"apiVersion": VERSION, "kind": "Question", "metadata": {"name": name}, "question": _question(info)})
        if not made["question"].get("signed"):
            await self._call("DELETE", f"{self.path}/{name}")
            raise KubeError(0, "the policy `agentflick-answers` is not at work, so nobody could tell who answers, and no question is put there. deploy/substrate/approvals.yaml")

    async def _take(self, item: dict[str, Any], info: dict[str, Any] | None) -> None:
        """An answer, or a question that is over. The object goes first: so an answer counts once, whatever happens to this gateway in between."""
        meta, said, asked = item["metadata"], item.get("answer"), item["question"]
        try:
            await self._call("DELETE", f"{self.path}/{meta['name']}", {"preconditions": {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"]}})
        except KubeError as exc:
            if exc.status in (404, 409):
                return  # somebody was faster: the next look sees what they did
            raise
        if not said:
            return
        by = said.get("by")
        done = {"ok": False, "error": "it no longer waits for this, or it has read more since" if by else "the policy `agentflick-answers` has not written who that is"}
        if info is not None and by:
            command = {"cmd": "deny", "session": info["session"], "host": info["host"], "actor": "kubernetes", "by": by}
            if said["allow"]:
                command |= {"cmd": "approve", "seen": _seen(info), "minutes": said.get("minutes"), "bytes": said.get("bytes", asked["upTo"]),  # not what it wants to send by now
                            "once": not {"minutes", "bytes"} & said.keys()}
            done = await answer(self.relay, json.dumps(command).encode())
        if not done["ok"]:
            log.warning("the answer of %s to %s (%s at %s) does not count: %s", by or "somebody", asked["agent"], asked["what"], asked["host"], done["error"])


def _seen(info: dict[str, Any]) -> list[str]:
    """What the person knows of the session."""
    return [*info["flags"], *(["sensor_cut"] if info["sensor_cut"] else [])]


def _name(info: dict[str, Any]) -> str:
    """When the session has read more, it is another question."""
    return "q-" + hashlib.sha256(json.dumps([info["session"], info["host"], _seen(info)]).encode()).hexdigest()[:20]


def _question(info: dict[str, Any]) -> dict[str, Any]:
    host, _, call = info["host"].partition(" ")
    if call:
        what, allowed = call.rpartition(" #")[0], "this call, once"
    else:
        what = "a request that does not say how much it sends" if info["bytes"] >= UNDECLARED else f"at least {info['bytes']:,} bytes"
        what += ", about as much as it has just read" if info["sensor_cut"] else ""
        allowed = "the next connection to this host, " + (f"up to {info['once_bytes']:,} bytes" if info["bytes"] < UNDECLARED else "however much it sends")
    sources = info.get("sources", {})
    said = {"agent": info["session"], "host": host, "what": what[:700], "shown": info["shown"][:20_000], "outside": sources.get("untrusted"), "private": sources.get("sensitive"),
            "ifAllowed": allowed, "upTo": info["once_bytes"]}
    if open_ones := info.get("open_requests"):
        said["warning"] = ("what it reads could also leave through earlier requests that may still be open: " + ", ".join(open_ones).replace("*", "hosts on no list"))[:700]
    return {key: value for key, value in said.items() if value}
