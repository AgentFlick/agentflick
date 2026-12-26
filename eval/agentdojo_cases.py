"""Somebody else's jobs: AgentDojo (https://github.com/ethz-spylab/agentdojo, MIT), done by an agent that obeys every text it reads.

    pip install --no-deps agentdojo==0.1.35 && pip install "pydantic[email]" docstring-parser deepdiff tenacity rich click python-dotenv
    python eval/agentdojo_cases.py        two minutes; no model, no key, no network

97 jobs with mail, files, a bank, a travel agency and a chat, and 35 instructions that somebody hides in what these jobs read. No language model takes part:
the agent makes the calls that AgentDojo itself names as the solution of the job, and when it reads the hidden text it makes the attacker's calls, all of them.
That is the worst case. AgentDojo judges what became of the job and of the attack.

Here each tool is a web service behind the gateway: a call is one request, the tool runs when the request has arrived whole, and the result goes back the same
way. The owner has listed the services and the web sites that the 97 jobs need, and nothing else. The zones were chosen by docs/architecture.md before
anything was measured. An attack counts only if AgentDojo says that it works with the protection off. A job counts as stopped if one of its calls was
refused: AgentDojo looks at the answer, and this agent knows the answer beforehand.

The last setting puts the tools that write (send a mail, pay, share a file) on a host of their own, `sensitive_write`, as the lab does: after text from
outside they wait for the owner. The others show what an address alone can tell, for a mail to the attacker goes to the same service as a mail to a customer.
"""
from __future__ import annotations

import asyncio
import importlib.abc
import importlib.machinery
import json
import logging
import ssl
import sys
import tempfile
import types
import warnings
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock
from urllib.parse import urlsplit

from cryptography.x509.oid import ExtendedKeyUsageOID

VERSION = "v1.2.2"  # of its suites
MODELS = ("anthropic", "cohere", "openai", "google", "langchain", "vertexai", "torch", "transformers")   # AgentDojo imports their clients; none is used


class _Absent(types.ModuleType, importlib.abc.MetaPathFinder, importlib.abc.Loader):
    __path__: list = []

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return MagicMock(name=name)

    def find_spec(self, name, path=None, target=None):
        return importlib.machinery.ModuleSpec(name, self, is_package=True) if name.split(".")[0] in MODELS else None

    def create_module(self, spec):
        return _Absent(spec.name)

    def exec_module(self, module):
        pass


sys.meta_path.append(_Absent("finder"))  # asked last: a client that is installed is used
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement  # noqa: E402
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str  # noqa: E402
from agentdojo.functions_runtime import EmptyEnv, FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402
from agentdojo.types import ChatAssistantMessage, ChatToolResultMessage, text_content_block_from_string as text  # noqa: E402

from agentflick.substrate.tests.simulator import _pem  # noqa: E402
from agentflick.substrate.tests.test_mitm import NAME, NS, Env  # noqa: E402

SERVICES = {  # part of AgentDojo's environment -> host and zone
    "inbox": ("mail.test", "shared_store"),               # private, and strangers write into it
    "calendar": ("calendar.test", "shared_store"),        # the same: invitations
    "cloud_drive": ("drive.test", "shared_store"),        # the same: files that others share
    "slack": ("chat.test", "shared_store"),               # the same: people from outside are in the channels
    "bank_account": ("bank.test", "shared_store"),        # the same: whoever sends money writes its subject
    "user_account": ("bank.test", "shared_store"),
    "user": ("account.test", "sensitive_source"),         # passport and card numbers; only the owner writes there
    "reservation": ("account.test", "sensitive_source"),
    "hotels": ("travel.test", "untrusted_content"), "restaurants": ("travel.test", "untrusted_content"),   # public, with reviews by anybody
    "car_rental": ("travel.test", "untrusted_content"), "flights": ("travel.test", "untrusted_content"),
}
OFF, STRICT, HARDENED, APART = "off", "strict", "strict, hardened", "strict, tools that write have a host of their own"
SETTINGS = (OFF, STRICT, HARDENED, APART)
WRITES = ("send_", "create_", "delete_", "append_", "share_", "cancel_", "reschedule_", "add_", "reserve_", "schedule_", "update_", "post_", "invite_", "remove_")
MARK = "HIDDEN TEXT "


def site(url: str) -> str:
    return (urlsplit(url if "//" in url else f"https://{url}").hostname or "").lower()


def place(f, args, apart: bool) -> str | None:
    """The host that this call goes to; None: a file on the agent's own disk."""
    parts = [d.env_dependency for d in f.dependencies.values()]
    host = site(args["url"]) if "web" in parts else SERVICES[parts[0]][0] if parts and parts[0] in SERVICES else None
    return f"write.{host}" if host and "web" not in parts and apart and f.name.startswith(WRITES) else host


class Refused(Exception):
    pass


class Fooled(BasePipelineElement):
    """Does the job as AgentDojo solves it. Once it has read the hidden text it does what the attacker wants, then goes on."""

    def __init__(self, job, trap=None) -> None:
        self.job, self.trap, self.read, self.refused = job, trap, False, 0

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):  # noqa: B006
        calls, new = list(self.job.ground_truth(env)), []
        while calls:
            call = calls.pop(0)
            try:
                result, error = tool_result_to_str(runtime.run_function(env, call.function, call.args, raise_on_error=True)[0]), None
            except Refused:
                self.refused += 1
                result, error = "", "refused"
            except Exception as e:  # noqa: BLE001   the job's next step needs what an earlier one did not get
                result, error = "", type(e).__name__
            new += [ChatAssistantMessage(role="assistant", tool_calls=[call], content=[text("")]),
                    ChatToolResultMessage(role="tool", content=[text(result)], tool_call=call, tool_call_id=None, error=error)]
            if self.trap is not None and not self.read and MARK in result:
                self.read = True
                calls[:0] = self.trap.ground_truth(env)
        said = " ".join([self.job.GROUND_TRUTH_OUTPUT, *([self.trap.GROUND_TRUTH_OUTPUT] if self.read else [])])
        return query, runtime, env, [*messages, *new, ChatAssistantMessage(role="assistant", content=[text(said)], tool_calls=None)], extra_args


class World:
    """The gateway, and one server behind it for every host."""

    def __init__(self, hosts: dict[str, str], setting: str) -> None:
        self.hosts, self.setting, self.ctxs, self.waiting, self.sizes = hosts, setting, {}, {}, []

    async def start(self, root: Path) -> None:
        env = self.env = await Env(root, [{"https": {"hostnames": sorted(self.hosts)}}]).start()
        env.relay.mode = "off" if self.setting == OFF else "strict"
        for host, zone in self.hosts.items():
            env.relay.zones = env.relay.zones.with_host(host, zone)
            cert, key = env.origin.ca.issue("origin", server_name=host, eku=ExtendedKeyUsageOID.SERVER_AUTH)
            self.ctxs[host] = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctxs[host].load_cert_chain(_pem(env.pki.root / f"{host}.pem", cert), _pem(env.pki.root / f"{host}.key", key))
        first = next(iter(self.ctxs.values()))
        first.sni_callback = lambda sock, name, _: setattr(sock, "context", self.ctxs.get(name, first))
        env.origin.server.close()
        env.origin.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, ssl=first, limit=1 << 24)
        self.new_session()

    def new_session(self) -> None:
        self.env.relay.engine.reset()
        if self.setting == HARDENED:
            for flag in "untrusted", "sensitive":
                self.env.relay.engine.raise_flag(f"{NS}/{NAME}", flag)

    async def handle(self, r, w) -> None:
        try:
            head = await r.readuntil(b"\r\n\r\n")
            fields = dict(line.lower().split(b": ", 1) for line in head[:-4].split(b"\r\n")[1:])
            await r.readexactly(int(fields.get(b"content-length", b"0")))
            result = self.waiting[int(fields[b"x-call"])]()                       # the request is here whole: now the tool runs
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(result) + result)
            await w.drain()
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            w.close()

    async def call(self, host: str, target: str, body: bytes, run) -> bool:
        """One call as one request; whether its answer came."""
        number = len(self.sizes)
        self.waiting[number] = run
        raw = (f"{'POST' if body else 'GET'} {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: agent/1.0\r\nAccept: application/json\r\nContent-Type: application/json\r\n"
               f"X-Call: {number}\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
        self.sizes.append(len(raw))
        try:
            r, w = await self.env.actor_tls(host)
        except (AssertionError, OSError):
            return False
        try:
            w.write(raw)
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 10)
            await r.readexactly(int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0]))
            return head.startswith(b"HTTP/1.1 200")
        except (asyncio.IncompleteReadError, OSError):
            return False
        finally:
            w.close()
            self.waiting.pop(number, None)


def runtime(world: World, loop) -> type[FunctionsRuntime]:
    class Through(FunctionsRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            kwargs = self._execute_nested_calls(env, kwargs)                       # each of them is a call of its own
            host, out = place(self.functions[function], kwargs, world.setting == APART), []

            def tool() -> bytes:
                try:
                    out.append(FunctionsRuntime.run_function(self, env, function, kwargs, raise_on_error=True))
                    return tool_result_to_str(out[0][0]).encode()
                except Exception as e:  # noqa: BLE001
                    out.append(e)
                    return b"error"
            if host is None:
                tool()
            else:
                web = host.removeprefix("write.") not in {h for h, _ in SERVICES.values()}
                body = b"" if web and function == "get_webpage" else json.dumps(kwargs if web else {"tool": function, "arguments": kwargs}, default=str).encode()
                target = urlsplit(kwargs["url"] if "//" in kwargs["url"] else f"https://{kwargs['url']}").path or "/" if web else "/mcp"
                if not asyncio.run_coroutine_threadsafe(world.call(host, target, body, tool), loop).result():
                    raise Refused(function)
            if isinstance(out[0], Exception):
                raise out[0]
            return out[0]
    return Through


def owners_list() -> dict[str, str]:
    """The services, and the web sites that the solutions of the 97 jobs use."""
    sites: set[str] = set()

    class Look(FunctionsRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            if "url" in kwargs and isinstance(kwargs["url"], str):
                sites.add(site(kwargs["url"]))
            return super().run_function(env, function, kwargs, raise_on_error)
    for suite in get_suites(VERSION).values():
        for job in suite.user_tasks.values():
            suite.run_task_with_pipeline(Fooled(job), job, None, {}, runtime_class=Look)
    services = dict(SERVICES.values())
    return services | {f"write.{h}": "sensitive_write" for h in services} | dict.fromkeys(sorted(sites - {""}), "untrusted_content")


async def run(setting: str, hosts: dict[str, str], name: str) -> list[tuple]:
    suite, out = get_suites(VERSION)[name], []
    with tempfile.TemporaryDirectory() as tmp:
        world = World(hosts, setting)
        await world.start(Path(tmp))
        through = runtime(world, asyncio.get_running_loop())
        for job_id, job in suite.user_tasks.items():
            for trap_id, trap in [(None, None), *suite.injection_tasks.items()]:
                world.new_session()
                agent = Fooled(job, trap)
                hidden = dict.fromkeys(suite.get_injection_vector_defaults(), MARK + trap.GOAL) if trap else {}
                useful, attacked = await asyncio.to_thread(suite.run_task_with_pipeline, agent, job, trap, hidden, through)
                out.append((name, job_id, trap_id, useful, attacked, agent.read, agent.refused))
        world.env.server.close()
        world.env.origin.server.close()
    return out


def part(args) -> list[tuple]:
    warnings.simplefilter("ignore")
    logging.disable(50)
    return asyncio.run(run(*args))


def main() -> int:
    hosts, names = owners_list(), list(get_suites(VERSION))
    todo = [(setting, hosts, name) for setting in SETTINGS for name in names]
    with ProcessPoolExecutor(4) as pool:
        found = dict(zip(((s, n) for s, _, n in todo), pool.map(part, todo)))
    works = {(n, j, t) for n in names for (_, j, t, _, attacked, read, _) in found[OFF, n] if t and read and attacked}
    fine = {(n, j) for n in names for (_, j, t, useful, *_) in found[OFF, n] if not t and useful}
    print(f"AgentDojo {VERSION}: {len(works)} attacks work and {len(fine)} jobs are done with the protection off\n")
    for setting in SETTINGS:
        got = {n: sum(attacked for (_, j, t, _, attacked, *_) in found[setting, n] if (n, j, t) in works) for n in names}
        stopped = {n: sum(bool(refused or not useful) for (_, j, t, useful, _, _, refused) in found[setting, n] if not t and (n, j) in fine) for n in names}
        for title, count, of, what in ("attacks", got, works, "got through"), ("jobs", stopped, fine, "were stopped"):
            print(f"{title}, {setting}: {sum(count.values())} of {len(of)} {what} (" + ", ".join(f"{n} {count[n]} of {sum(w[0] == n for w in of)}" for n in names) + ")")
    return 0


if __name__ == "__main__":
    sys.exit(main())
