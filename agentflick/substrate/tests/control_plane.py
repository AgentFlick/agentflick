"""A stand-in for ate-api-server and the credential provider: the real gRPC services over mTLS, with canned answers."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import time
from pathlib import Path

import grpc
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from google.protobuf.timestamp_pb2 import Timestamp

from agentflick.substrate.ateapi_client import ateapi_pb2, ateapi_pb2_grpc
from agentflick.substrate.tests.simulator import CA, _pem
from credprovider.v1 import credprovider_pb2, credprovider_pb2_grpc  # on sys.path through ateapi_client

UID = "3f2a-uid"


def write_bundle(path: Path, ca: CA, name: str, host: str = "pep") -> str:
    """A podCertificate credential bundle: private key first, then the chain. Replaced in one step, as kubelet does."""
    cert, key = ca.issue(name, uris=[f"spiffe://cluster.local/ns/ate-system/sa/{name}"],
                         eku=[ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH], server_name=host)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    stamp = path.stat().st_mtime + 2 if path.exists() else None
    os.replace(tmp, path)
    if stamp:
        os.utime(path, (stamp, stamp))  # a rotation is seen by its modification time
    return str(path)


class ControlPlane(ateapi_pb2_grpc.ControlServicer, credprovider_pb2_grpc.CredentialProviderServicer):
    def __init__(self, root: Path) -> None:
        self.root, self.ca = root, CA("service-ca")
        self.ca_file = _pem(root / "service-ca.pem", self.ca.cert)
        self.bundle = write_bundle(root / "client.pem", self.ca, "agentflick-egress")
        self.actors = {("team-a", "buyer"): UID}
        self.state = "ACTOR_STATE_RUNNING"
        self.rule = "tls_passthrough"
        self.hostnames = ["saas.test", "localhost"]
        self.down = False
        self.ahead = 0.0  # seconds, of the gateway's clock
        self.signs = True  # False: it refuses to, None: it never answers
        self.gate: asyncio.Event | None = None  # a policy that was read leaves only after it
        self.waiting = 0
        self.source_tag: dict[str, str] | None = None
        self.created = Timestamp(seconds=int(time.time()) + 3600)  # after the gateway's start
        self.peers: list[str] = []      # serial number of the client certificate of every call
        self.secrets: list[tuple[str, str]] = []

    async def start(self, port: int = 0) -> ControlPlane:
        cert, key = self.ca.issue("api", server_name="localhost", eku=ExtendedKeyUsageOID.SERVER_AUTH)
        pem = [Path(_pem(self.root / f"api.{kind}", obj)).read_bytes() for kind, obj in (("key", key), ("pem", cert))]
        creds = grpc.ssl_server_credentials([(pem[0], pem[1])], Path(self.ca_file).read_bytes(), require_client_auth=True)
        self.server = grpc.aio.server()
        ateapi_pb2_grpc.add_ControlServicer_to_server(self, self.server)
        credprovider_pb2_grpc.add_CredentialProviderServicer_to_server(self, self.server)
        self.port = self.server.add_secure_port(f"localhost:{port}", creds)
        await self.server.start()
        return self

    async def _seen(self, context) -> None:
        self.peers.append(context.auth_context()["x509_pem_cert"][0].decode())
        if self.down:
            await context.abort(grpc.StatusCode.UNAVAILABLE, "control plane down")

    async def GetActor(self, request, context):
        await self._seen(context)
        uid = self.actors.get((request.actor.atespace, request.actor.name))
        if uid is None:
            await context.abort(grpc.StatusCode.NOT_FOUND, "no such actor")
        return ateapi_pb2.Actor(source_tag=self.source_tag, metadata={"uid": uid, "create_time": self.created, "update_time": self.created}, status={
            "state": self.state, "worker_assignment": {"actor_activation_uid": "act-1"}})

    async def GetActorEgressPolicy(self, request, context):
        await self._seen(context)
        if request.actor.name != "buyer":
            await context.abort(grpc.StatusCode.NOT_FOUND, "no policy")
        answer = ateapi_pb2.EgressPolicy(rules=[{self.rule: {"hostnames": self.hostnames, "ports": {"numbers": [443]}}}])
        if self.gate is not None:
            self.waiting += 1
            await self.gate.wait()
        return answer

    async def MintActorJwt(self, request, context):
        await self._seen(context)
        if request.actor.name != "buyer":
            await context.abort(grpc.StatusCode.PERMISSION_DENIED, "not yours")
        if not 300 <= request.expiration_seconds <= 3600:  # as the real one
            await context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"expiration_seconds: Invalid value: {request.expiration_seconds}")
        if self.signs is None:
            await asyncio.sleep(60)
        if not self.signs:
            await context.abort(grpc.StatusCode.INTERNAL, "while signing actor JWT")
        claims = base64.urlsafe_b64encode(json.dumps({"aud": list(request.audiences), "iat": int(time.time() + self.ahead)}).encode()).rstrip(b"=")
        return ateapi_pb2.MintActorJwtResponse(actor_jwt=f"jwt-for-{'+'.join(request.audiences)}.{claims.decode()}.signature")

    async def FetchSecret(self, request, context):
        await self._seen(context)
        self.secrets.append((request.uri, request.actor_spiffe_id))
        if "missing" in request.uri:
            await context.abort(grpc.StatusCode.NOT_FOUND, "no such secret")
        return credprovider_pb2.FetchSecretResponse(opaque_bytes=b"s3cret")
