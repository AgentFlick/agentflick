"""The calls to Kubernetes' API that the gateway needs, with the service account of its pod. They block: call them in a thread."""

from __future__ import annotations

import http.client
import json
import logging
import os
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger("agentflick.substrate.kube")

ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
ADDRESS, COPY = "agentflick.dev/address", "agentflick.dev/copy"  # annotations of the Lease


class KubeError(OSError):
    """Kubernetes refused a call (`status`), or gave no answer (0): then nobody knows whether it was carried out."""

    def __init__(self, status: int, why: str) -> None:
        super().__init__(f"Kubernetes' API: {why}")
        self.status = status


class Kube:
    def __init__(self, timeout: float = 3.0) -> None:
        host = os.environ["KUBERNETES_SERVICE_HOST"]  # in every pod
        self.server = f"{f'[{host}]' if ':' in host else host}:{os.environ.get('KUBERNETES_SERVICE_PORT', '443')}"
        self.account, self.timeout = Path(os.environ.get("KUBE_ACCOUNT", ACCOUNT)), timeout

    def call(self, method: str, path: str, body: Any = None, content: str = "application/json") -> dict[str, Any]:
        try:
            tls = ssl.create_default_context(cafile=str(self.account / "ca.crt"))
            tls.verify_flags &= ~ssl.VERIFY_X509_STRICT  # Python 3.13 turns it on, and the CAs of many clusters lack an extension that it wants
            conn = http.client.HTTPSConnection(self.server, timeout=self.timeout, context=tls)
            try:
                headers = {"Authorization": f"Bearer {(self.account / 'token').read_text().strip()}", "Content-Type": content}  # the token changes
                conn.request(method, path, None if body is None else json.dumps(body), headers)
                answer = conn.getresponse()
                said = json.loads(answer.read() or b"{}")
            finally:
                conn.close()
        except (http.client.HTTPException, ValueError, OSError) as exc:
            raise KubeError(0, f"no answer to {method} {path}: {exc!r}") from exc
        if answer.status >= 400:
            raise KubeError(answer.status, f"{method} {path}: {answer.status} {said.get('message', '')}")
        return said


@dataclass(frozen=True)
class Names:
    """What the Lease says: `holder` is at work, at `address`, and `copy` knows all that it knows. "": nobody."""

    holder: str = ""
    address: str = ""
    copy: str = ""
    seen: Any = None  # the object as it was read; None: there is none


class Lease:
    """A Lease object of Kubernetes, in which only who has seen its last state can write."""

    def __init__(self, kube: Kube, namespace: str, name: str) -> None:
        self.kube, self.namespace, self.name = kube, namespace, name
        self.path = f"/apis/coordination.k8s.io/v1/namespaces/{namespace}/leases"

    def read(self) -> Names:
        try:
            lease = self.kube.call("GET", f"{self.path}/{self.name}")
        except KubeError as exc:
            if exc.status == 404:
                return Names()
            raise
        notes = lease["metadata"].get("annotations") or {}
        return Names((lease.get("spec") or {}).get("holderIdentity") or "", notes.get(ADDRESS, ""), notes.get(COPY, ""), lease)

    def write(self, before: Names, holder: str, address: str, copy: str) -> bool:
        """False: somebody has written since `before` was read, and nothing happens."""
        lease = before.seen or {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease", "metadata": {"name": self.name}}
        now, spec = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), dict(lease.get("spec") or {})
        if holder != before.holder:
            spec |= {"acquireTime": now, "leaseTransitions": spec.get("leaseTransitions", 0) + 1}
        # The time makes every write a change. One without a change gives the object no new version, and then a write from before that is still on its way would count.
        spec |= {"holderIdentity": holder, "renewTime": now}
        notes = (lease["metadata"].get("annotations") or {}) | {ADDRESS: address, COPY: copy}
        body = lease | {"spec": spec, "metadata": lease["metadata"] | {"annotations": notes}}
        try:
            self.kube.call("PUT" if before.seen else "POST", f"{self.path}/{self.name}" if before.seen else self.path, body)
        except KubeError as exc:
            if exc.status == 409:
                return False
            raise
        return True

    def gone(self, who: str) -> bool:
        """Whether the pod of this process is no more. It stays in the list until all its processes have ended."""
        try:
            self.kube.call("GET", f"/api/v1/namespaces/{self.namespace}/pods/{who.partition('/')[0]}")
        except KubeError as exc:
            if exc.status == 404:
                return True
            raise
        return False

    def not_ready(self, who: str) -> None:
        """Takes the pod of this process out of its Service. When a whole node is gone, Kubernetes itself does so after 40 seconds or more, and until then half of all new
        connections go there. If the pod is well after all, its kubelet puts this right."""
        pod, now = who.partition("/")[0], datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        ready = {"type": "Ready", "status": "False", "reason": "NoAnswer", "message": "the other gateway goes on without this one", "lastTransitionTime": now}
        try:
            self.kube.call("PATCH", f"/api/v1/namespaces/{self.namespace}/pods/{pod}/status", {"status": {"conditions": [ready]}}, "application/strategic-merge-patch+json")
        except KubeError as exc:
            log.warning("connections may still go to %s: %s", pod, exc)
