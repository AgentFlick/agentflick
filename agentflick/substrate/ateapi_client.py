"""ActorDirectory backed by ate-api-server (gRPC over mTLS), as atenet-egress uses it.

Auth: the client cert is the pod's podidentity.podcert.ate.dev credential bundle; ateapi grants the
egress_gateway role (read actors and their egress policies) to the SPIFFE IDs in --egress-gateway-spiffe-id
(default: the atenet-egress service account). The server CA is the servicedns.podcert.ate.dev trust bundle.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

import grpc
from google.protobuf.json_format import MessageToDict

sys.path.insert(0, str(Path(__file__).with_name("gen")))  # generated stubs import `ateapi.v1`
from ateapi.v1 import ateapi_pb2, ateapi_pb2_grpc  # noqa: E402

from agentflick.substrate.pep import ActorStatus  # noqa: E402

log = logging.getLogger("agentflick.substrate")

RPC_TIMEOUT = 5.0
ASK_AGAIN = 30.0  # when ate-api did not say what time it is
POLICY_TTL = 10.0  # like atenet-egress --egress-policy-cache-ttl
# The pods behind the name change, and gRPC tries a dead address for 20 s by default. So: 2 s for one try, and a call waits for the next, within its timeout.
RECONNECT = [("grpc.min_reconnect_backoff_ms", 2000), ("grpc.service_config", '{"methodConfig": [{"name": [{}], "waitForReady": true}]}')]


def _split_bundle(pem: bytes) -> tuple[bytes, bytes]:
    """podCertificate credential bundle: private key block first, then the chain."""
    marker = b"-----BEGIN CERTIFICATE-----"
    i = pem.index(marker)
    return pem[:i], pem[i:]


def activation(st: Any) -> tuple[str, bool]:
    """(activation id, nothing can have been carried over) from an actor's status; fails closed.

    Protobuf3 gives a field the server never sent the value 0 / empty, which here would read as "no snapshot, first
    generation" and wipe the session's taint and lifetime budget. So both answers depend on `actor_activation_uid`: a server that
    does not send it gets no reset at all (instance "") and never counts as fresh. While an actor is RESUMING the id is missing on every
    server; ActivationTracker uses that answer only for an actor whose earlier activation had one.
    A Restore of the actor's own snapshot also starts a new activation, so "fresh" needs every snapshot to be a template
    baseline and no volume (measured on a kind cluster: a new actor shows one TAG snapshot, generation 1).
    """
    uid = st.worker_assignment.actor_activation_uid
    if not uid and st.state != ateapi_pb2.ACTOR_STATE_RESUMING:
        return "", False
    # Every actor made from a template starts from the template's golden snapshot (owner TAG, generation 1): that is
    # the template's baseline, not this actor's past. Only a snapshot the actor took of itself (owner ACTOR) can carry
    # the injection or a secret over; one assigned generation past the tags' means such a snapshot existed, even if it
    # was pruned from the list. An unknown owner (0) is treated as the actor's own.
    # An actor started from a tag someone cut (Actor.source_tag) looks the same here; ActivationTracker tells it apart.
    snaps = list(st.snapshots)
    only_tags = all(s.owner == ateapi_pb2.SNAPSHOT_OWNER_TAG for s in snaps)
    newest_tag = max((s.generation for s in snaps), default=0)
    return uid, only_tags and not st.external_volumes and st.last_assigned_generation <= newest_tag


class RotatingChannel:
    """mTLS gRPC client that is rebuilt when the certificate files change: the pod certificate is short-lived and kubelet
    replaces it in place, so a client that read it once stops working when it expires. And when a connection that stood gives no answer: its
    server may be gone with its node, nothing says so, and the kernel gives up only after some 15 minutes."""

    def __init__(self, stub_cls: Any, address: str, ca_file: str, client_bundle: str,
                 options: list[tuple[str, str]] | None = None) -> None:
        self.stub_cls, self.target, self.options = stub_cls, address.removeprefix("dns:///"), [*RECONNECT, *(options or [])]
        self.ca_file, self.client_bundle = ca_file, client_bundle
        self._mtimes: tuple[float, float] | None = None
        self._stub: Any = None
        self._channel: Any = None

    async def call(self, method: str, request: Any, timeout: float) -> Any:
        stub, channel = self.stub(), self._channel
        try:
            return await getattr(stub, method)(request, timeout=timeout)
        except grpc.aio.AioRpcError as exc:
            if exc.code() == grpc.StatusCode.DEADLINE_EXCEEDED and channel is self._channel and channel.get_state() == grpc.ChannelConnectivity.READY:
                self._mtimes = None  # the next call makes a new connection
            raise

    def stub(self) -> Any:
        mtimes = (os.stat(self.client_bundle).st_mtime, os.stat(self.ca_file).st_mtime)
        if mtimes != self._mtimes:
            key, chain = _split_bundle(Path(self.client_bundle).read_bytes())
            creds = grpc.ssl_channel_credentials(Path(self.ca_file).read_bytes(), key, chain)
            # The old channel is dropped, not closed: calls still running on it finish, then it is collected.
            self._channel = grpc.aio.secure_channel(self.target, creds, options=self.options)
            self._stub = self.stub_cls(self._channel)
            self._mtimes = mtimes
        return self._stub


class AteApiDirectory:
    def __init__(self, address: str, ca_file: str, client_bundle: str, timeout: float = RPC_TIMEOUT) -> None:
        self._control = RotatingChannel(ateapi_pb2_grpc.ControlStub, address, ca_file, client_bundle).call
        self.timeout = timeout
        # shortcut: one entry per actor name stays until a restart; drop the expired ones when ActivationTracker drops its actors.
        self._policies: dict[tuple[str, str], tuple[float, str, list[dict[str, Any]] | None]] = {}
        self._started, self._since = time.monotonic(), None
        self._ask_at, self._asking = 0.0, asyncio.Lock()
        self._uids: dict[tuple[str, str], str] = {}  # an actor may be deleted and another one made with its name: that one has a policy of its own

    async def status(self, atespace: str, name: str) -> ActorStatus | None:
        req = ateapi_pb2.GetActorRequest(actor=ateapi_pb2.ObjectRef(atespace=atespace, name=name))
        try:
            actor = await self._control("GetActor", req, self.timeout)
        except grpc.aio.AioRpcError as exc:
            if exc.code() == grpc.StatusCode.NOT_FOUND:
                return None
            raise  # control plane failure: the PEP fails closed
        st = actor.status
        instance, fresh = activation(st)
        meta = actor.metadata
        self._uids[atespace, name] = meta.uid
        return ActorStatus(meta.uid, ateapi_pb2.ActorState.Name(st.state), instance, fresh,
                           meta.create_time.ToMilliseconds() / 1000, meta.update_time.ToMilliseconds() / 1000,
                           # set only if the caller of CreateActor named a tag; empty for the template's own golden snapshot
                           f"{actor.source_tag.atespace}/{actor.source_tag.name}" if actor.HasField("source_tag") else "",
                           meta.version, await self._start_there(atespace, name))

    async def _start_there(self, atespace: str, name: str) -> float:
        """When this gateway started, by the clock of ate-api, which stamps the records of the actors. By a clock here that is an hour slow, an actor
        that is an hour old would be a new one. Asked for once: a token for an actor has the time on it, and this one is thrown away. Augment mode has
        two seconds for all of this."""
        async with self._asking:
            if self._since is None and (asked := time.monotonic()) >= self._ask_at:
                try:
                    claims = (await asyncio.wait_for(self.mint_actor_jwt(atespace, name, ["agentflick-clock"], 300), 1)).split(".")[1]
                    self._since = json.loads(base64.urlsafe_b64decode(claims + "=="))["iat"] - (asked - self._started)
                except (LookupError, ValueError, TypeError, TimeoutError) as exc:
                    if not self._ask_at:
                        log.warning("ate-api does not say what time it is (%r): whether an actor is older than this gateway is judged by the clock here", exc)
                    self._ask_at = time.monotonic() + ASK_AGAIN
        return time.time() - (time.monotonic() - self._started) if self._since is None else self._since

    async def egress_policy(self, atespace: str, name: str, uid: str = "") -> list[dict[str, Any]] | None:
        """`uid`: of the actor that asks, as its certificate has it. Without one it is the actor that status() saw last."""
        key = (atespace, name)
        uid, hit = uid or self._uids.get(key, ""), self._policies.get(key)
        if hit and hit[1] == uid and time.monotonic() - hit[0] < POLICY_TTL:
            return hit[2]
        req = ateapi_pb2.GetActorEgressPolicyRequest(actor=ateapi_pb2.ObjectRef(atespace=atespace, name=name),
                                                     name="default")
        try:
            policy = await self._control("GetActorEgressPolicy", req, self.timeout)
            rules = MessageToDict(policy, preserving_proto_field_name=True).get("rules", [])
        except grpc.aio.AioRpcError as exc:
            if exc.code() != grpc.StatusCode.NOT_FOUND:
                raise
            rules = None
        self._policies[key] = (time.monotonic(), uid, rules)
        return rules

    async def mint_actor_jwt(self, atespace: str, name: str, audiences: list[str], expiration_seconds: int) -> str:
        req = ateapi_pb2.MintActorJwtRequest(actor=ateapi_pb2.ObjectRef(atespace=atespace, name=name),
                                             audiences=audiences, expiration_seconds=expiration_seconds)
        try:
            return (await self._control("MintActorJwt", req, self.timeout)).actor_jwt
        except grpc.aio.AioRpcError as exc:
            raise LookupError(f"ateapi refused to mint an actor JWT: {exc.code().name}") from exc


class CredentialProviderClient:
    """Substrate credential provider (FetchSecret), e.g. the reference k8s-credential-provider.

    The provider admits one injector SPIFFE ID (its --injector-identity): this PEP's service account.
    """

    def __init__(self, address: str, server_name: str, ca_file: str, client_bundle: str) -> None:
        from credprovider.v1 import credprovider_pb2, credprovider_pb2_grpc  # generated, see hack/gen-ateapi.sh

        self._pb = credprovider_pb2
        self._provider = RotatingChannel(credprovider_pb2_grpc.CredentialProviderStub, address, ca_file, client_bundle,
                                         [("grpc.ssl_target_name_override", server_name)]).call

    async def fetch(self, uri: str, actor_spiffe_id: str) -> bytes:
        try:
            resp = await self._provider("FetchSecret", self._pb.FetchSecretRequest(uri=uri, actor_spiffe_id=actor_spiffe_id), RPC_TIMEOUT)
        except grpc.aio.AioRpcError as exc:
            raise LookupError(f"credential provider refused {uri}: {exc.code().name}") from exc
        return resp.opaque_bytes
