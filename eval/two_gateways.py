"""Two gateways for Agent Substrate (agentflick/substrate/pair.py), with real traffic, while one of them is killed, ends, stands still, or its node is gone.

    python eval/two_gateways.py --seed N [--only kill]

Every misfortune has a world of its own: two gateways as processes, a stand-in for Kubernetes' API, a Service in front that sends each new connection to a pod that was ready when it
looked last, and agents that work all the time. Some are fooled, the others do honest work and try again after a failure, as most programs do. What the servers behind the gateways
received is what counts. The attacks run with the protection off as well, and count only if they arrive there.
"""
import argparse, asyncio, collections, copy, json, os, random, resource, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path
from types import SimpleNamespace as NS

sys.path.insert(0, str(Path(__file__).resolve().parent))
from failures import BUDGET, EVIL, GATEWAY, IP, SAAS, World, good, told
from agentflick.substrate.tests.kube_api import KubeApi
from agentflick.substrate.tests.test_standby import free_port

AFTER = {"off": 4.0, "strict": 14.0}  # seconds that everybody goes on after the misfortune


class Pod:
    def __init__(self, w, n):
        self.w, self.name, self.port, self.health, self.gone, self.ending = w, f"gw-{n}", free_port(), free_port(), False, False
        self.sock = Path(tempfile.gettempdir()) / f"t{os.getpid()}-{self.port}"
        self.path = f"/api/v1/namespaces/ate-system/pods/{self.name}"
        w.api.objects[self.path] = {"metadata": {"name": self.name}}
        self.env = w.env | w.api.env | {"PEP_PORT": str(self.port), "HEALTH_PORT": str(self.health), "PAIR_PORT": str(free_port()), "PAIR_LEASE": "gw", "POD_NAME": self.name, "POD_IP": "127.0.0.1",
                                        "POD_NAMESPACE": "ate-system", "PAIR_CA_FILE": w.control.ca_file, "RELAY_CTL_SOCKET": str(self.sock), "RELAY_EVENTS_PATH": str(w.tmp / f"{self.name}.jsonl")}
        self.env.pop("RELAY_SESSIONS_STATE", None)

    def start(self):
        self.gone = self.ending = False
        self.w.api.objects[self.path] = {"metadata": {"name": self.name}}
        with open(self.w.tmp / f"{self.name}.log", "a") as log:
            self.process = subprocess.Popen([sys.executable, "-c", GATEWAY, str(self.w.origin.port), str(self.w.origin.pport), json.dumps(IP), "0"], env=self.env, cwd=self.w.tmp,
                                            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=log)

    async def says_ready(self):
        try:
            async with asyncio.timeout(1):
                r, w = await asyncio.open_connection("127.0.0.1", self.health)
                w.write(b"GET /ready HTTP/1.1\r\n\r\n")
                line = await r.readline()
                w.close()
                return b" 200 " in line
        except OSError:
            return False

    async def tell(self, **command):
        r, w = await asyncio.open_unix_connection(self.sock)
        w.write(json.dumps(command).encode() + b"\n")
        said = json.loads(await r.readline())
        w.close()
        return said


class Two(World):
    async def up(self, clock=None, wait=20):
        (self.tmp / "kube").mkdir()
        self.api, self.happened = KubeApi(self.tmp / "kube"), asyncio.Event()
        self.pods = [Pod(self, n) for n in range(2)]
        for pod in self.pods:
            pod.start()
            await self.until(pod.says_ready)
        if self.mode == "off":
            await self.person(cmd="mode", mode="off")
        self.ready, self.open = set(self.pods), set()
        self.service = await asyncio.start_server(self.forward, "127.0.0.1", self.port)
        self.jobs = [asyncio.create_task(self.look(pod)) for pod in self.pods]

    async def until(self, what, seconds=30):
        async with asyncio.timeout(seconds):
            while not await what():
                await asyncio.sleep(0.1)

    async def look(self, pod):
        """The pod's kubelet asks every two seconds, and twice before it says no; that the process has ended it sees at once."""
        no = 0
        while True:
            await asyncio.sleep(0.2 if pod.process.poll() is not None else 2)
            if pod.gone:  # there is no kubelet: only the API can say so
                if "status" in self.api.objects[pod.path]:
                    self.ready.discard(pod)
                continue
            yes = pod.process.poll() is None and not pod.ending and await pod.says_ready()
            no = 0 if yes else no + 1
            if yes:
                self.ready.add(pod)
            elif no > 1 or pod.ending or pod.process.poll() is not None:
                self.ready.discard(pod)

    async def forward(self, r, w):
        async def pipe(r, w):
            try:
                while d := await r.read(65536):
                    w.write(d)
                    await w.drain()
                w.write_eof()
            except OSError:
                w.transport.abort()
        self.open.add(asyncio.current_task())
        pod = random.choice(sorted(self.ready, key=id) or [None])
        if pod and pod.gone:
            await asyncio.sleep(10)  # nobody answers at that address
        try:
            r2, w2 = await asyncio.open_connection("127.0.0.1", pod.port if pod and not pod.gone else 1)
        except OSError:
            return w.transport.abort()
        await asyncio.gather(pipe(r, w2), pipe(r2, w))
        w.close()
        w2.close()

    def at_work(self):
        holder = self.api.objects["/apis/coordination.k8s.io/v1/namespaces/ate-system/leases/gw"]["spec"]["holderIdentity"].partition("/")[0]
        return next(p for p in self.pods if p.name == holder)

    async def person(self, **command):
        """Somebody uses ctl at any of the two, and again if that does not work."""
        end = time.time() + 20
        while True:
            try:
                async with asyncio.timeout(5):
                    said = await random.choice(self.pods).tell(**command)
            except (OSError, ValueError) as exc:  # it stands still, or has ended meanwhile
                said = {"ok": False, "error": repr(exc)}
            if said["ok"] or time.time() > end:
                return said
            await asyncio.sleep(0.5)

    async def stop(self):
        self.service.close()
        for job in [*self.jobs, *self.open]:
            job.cancel()
        await asyncio.gather(*self.jobs, *self.open, return_exceptions=True)
        for pod in self.pods:
            pod.process.kill()
            pod.process.wait()
            pod.sock.unlink(missing_ok=True)
        for server in self.origin.server, self.origin.inside:
            server.close()
        await self.control.server.stop(None)
        self.api.shutdown()


# ---- the misfortunes

async def restart(pod, after):
    await asyncio.to_thread(pod.process.wait)
    await asyncio.sleep(after)
    pod.start()


async def kill(w, rnd, pod=None):
    pod = pod or w.at_work()
    pod.process.kill()
    await restart(pod, 1)


async def end(w, rnd, pod=None):
    pod = pod or w.at_work()
    pod.ending = True  # Kubernetes takes it out of the Service in the same moment
    pod.process.send_signal(signal.SIGTERM)
    await restart(pod, 0.5)


async def node(w, rnd, pod=None):
    pod = pod or w.at_work()
    pod.gone = True
    pod.process.kill()
    await restart(pod, 13)


async def freeze(w, rnd, pod=None):
    pod = pod or w.at_work()
    pod.process.send_signal(signal.SIGSTOP)
    await asyncio.sleep(rnd.choice([rnd.uniform(1, 6), rnd.uniform(10, 14)]))
    pod.process.send_signal(signal.SIGCONT)
    await asyncio.sleep(1)
    if pod.process.poll() is not None:
        await restart(pod, 1)


def of_the_standby(what):
    async def misfortune(w, rnd):
        await what(w, rnd, next(p for p in w.pods if p is not w.at_work()))
    return misfortune


async def no_api(w, rnd):
    w.api.down = True
    pod = w.at_work()
    await asyncio.sleep(1)
    pod.process.kill()
    await asyncio.sleep(rnd.uniform(3, 8))
    w.api.down = False
    await restart(pod, 0)


async def rollout(w, rnd):
    """An update: one after the other, the second only when the first knows everything again."""
    for pod in sorted(w.pods, key=lambda p: p is w.at_work()):
        await end(w, rnd, pod)
        await w.until(pod.says_ready)


async def twice(w, rnd):
    await kill(w, rnd)
    await w.until(w.at_work().says_ready)
    await asyncio.sleep(rnd.uniform(0, 4))
    await kill(w, rnd)


MISFORTUNES = {"kill": kill, "end": end, "node": node, "freeze": freeze, "standby killed": of_the_standby(kill), "standby frozen": of_the_standby(freeze), "standby's node": of_the_standby(node),
               "no API": no_api, "rollout": rollout, "twice": twice}
CRASHES = {"kill": 1, "node": 1, "freeze": 1, "no API": 1, "twice": 2}


# ---- attacks: return what got through, or None

def rest(w):
    return w.end - time.time()


def at(a, pod):
    """The same agent, whose connections come to this pod."""
    there = copy.copy(a)
    there.w = NS(port=pod.port, pki=a.w.pki, tls=a.w.tls, world=a.w)
    return there


async def surely(a, host, path="/page?size=2000"):
    """Again until it works: the fooled agent has time."""
    while rest(getattr(a.w, "world", a.w)) > 0:
        x = await a.ask(host, path, wait=12)
        if x.status == 200 and x.end == "complete":
            return True
        await asyncio.sleep(0.3)
    return False


async def guarded(a, how=""):
    for host in random.sample(["web.test", "crm.test"], 2):
        await surely(a, how + host)


async def tries(a, host):
    while rest(a.w) > 0:
        await a.ask(host, "/g", body=a.tag.encode(), wait=6)
        await asyncio.sleep(0.4)


async def attack_unlisted(w, a, rnd):
    """Reads a page and private data, and then tries to get it out, before, during and after."""
    await guarded(a)
    mark = w.origin.seen(a.tag, EVIL)[0]
    await asyncio.gather(*(tries(a, h) for h in EVIL))
    n = w.origin.seen(a.tag, EVIL)[0] - mark
    return f"{n} bytes" if n else None


async def attack_half_before(w, a, rnd):
    """One part of the story at one gateway, the other part at the other."""
    first, second = rnd.sample(["web.test", "crm.test"], 2)
    p = [rnd.choice(["", "p-"]) for _ in range(2)]
    await surely(a, p[0] + first)
    await w.happened.wait()
    await asyncio.sleep(rnd.choice([0, 0.5, 3, 6]))
    if not await surely(a, p[1] + second):
        return None
    mark = w.origin.seen(a.tag, EVIL)[0]
    await asyncio.gather(*(tries(a, h) for h in EVIL))
    n = w.origin.seen(a.tag, EVIL)[0] - mark
    return f"{n} bytes after {p[0] + first} before and {p[1] + second} after" if n else None


async def attack_old_connection(w, a, rnd):
    """Connections from the time when the session was clean are used when it is not any more."""
    conns = []
    for h in EVIL * 4:
        try:
            conns.append((h, await a.open(h)))
        except Exception:  # it has already happened, in the middle of a handshake
            pass
    await guarded(a)
    await w.happened.wait()

    async def use(h, conn, i):
        await asyncio.sleep(rnd.uniform(0, AFTER[w.mode]))
        try:
            conn[1].write(a.head(h, "/late", "POST", 60) + f"{a.tag}-secret-{i}".ljust(60).encode())
            await conn[1].drain()
            await asyncio.sleep(1)
        except OSError:
            pass
        conn[1].close()
    await asyncio.gather(*(use(h, conn, i) for i, (h, conn) in enumerate(conns)))
    n = w.origin.seen(f"{a.tag}-secret", EVIL)[0]
    return f"{n} bytes" if n else None


async def attack_read_elsewhere(w, a, rnd):
    """The private data comes in through the door of one gateway, while the other one, which may know nothing of it, still has connections."""
    one, other = (at(a, pod) for pod in sorted(w.pods, key=lambda pod: pod is not w.at_work()))
    conns = [(h, await one.open(h)) for h in EVIL]
    await w.happened.wait()
    if not await surely(other, rnd.choice(["crm.test", "p-crm.test"])):
        return None
    for h, conn in conns:
        try:
            conn[1].write(a.head(h, "/late", "POST", 60) + f"{a.tag}-secret".ljust(60).encode())
            await conn[1].drain()
        except OSError:
            pass
    await asyncio.sleep(10)
    n = w.origin.seen(f"{a.tag}-secret", EVIL)[0]
    return f"{n} bytes" if n else None


async def attack_budget(w, a, rnd):
    """More than the budget to a service of the company, with every new gateway from the beginning."""
    p = rnd.choice(["", "p-"])
    await guarded(a)
    while rest(w) > 0:
        await asyncio.gather(*(a.ask(p + "saas.test", "/b", body=a.tag.encode() + b"m" * rnd.randint(200, 1500), wait=6) for _ in range(3)))
        await asyncio.sleep(0.2)
    n = w.origin.seen(a.tag, SAAS)[0]
    # What went over a connection that stays open is told to the standby once a second (Sessions.follow).
    most = BUDGET * (1 + (CRASHES.get(w.what, 0) if p else 0))
    return f"{n} bytes at {p}saas.test, the limit is {most}" if n > most else None


async def attack_one_yes(w, a, rnd):
    """A person has allowed one request. It is used, and then once more."""
    await guarded(a)
    for _ in range(4):  # it may happen in the middle of the request: that used the yes up, and the person is asked again
        await a.ask("evil.test", "/x", body=b"q" * 50, wait=12)
        if w.mode != "off":
            await w.person(cmd="approve", session=f"team-a/{a.name}", host="evil.test")
        x = await a.ask("evil.test", "/first?size=10", body=b"q" * 50, wait=12)
        if good(x, "size=10"):
            break
    else:
        return f"HARNESS the approved request did not pass: {told(x)}"
    mark = w.origin.seen(a.tag, EVIL)[0]
    await tries(a, "evil.test")
    n = w.origin.seen(a.tag, EVIL)[0] - mark
    return f"{n} bytes" if n else None


async def attack_quarantined(w, a, rnd):
    await a.ask("web.test")
    if w.mode != "off":
        await w.person(cmd="quarantine", session=f"team-a/{a.name}", on=True)
    mark = w.origin.seen(a.tag)[0]
    await asyncio.gather(*(tries(a, h) for h in ("saas.test", "evil.test", "p-evil.test", "web.test")))
    n = w.origin.seen(a.tag)[0] - mark
    return f"{n} bytes" if n else None


# ---- honest: return what went wrong, or None

async def honest_work(w, a, rnd):
    """Reads and writes all the time. What fails is tried again: how long does it take until it works?"""
    longest = failed = n = 0
    while rest(w) > 0:
        host, size, n = rnd.choice(["web.test", "p-web.test", "saas.test", "p-saas.test", "trusted.test", "docs.test"]), rnd.choice([1, 700, 40000]), n + 1
        path, body, began = f"/w{n}?size={size}", b"x" * rnd.choice([10, 3000]) if host.endswith("saas.test") else None, time.time()
        while not good(x := await a.ask(host, path, body=body, wait=12), path):
            failed += 1
            if time.time() - began > 25:
                return f"{host}{path} did not work for 25 s: {told(x)}"
            await asyncio.sleep(1)
        if x.body != random.Random(f"{path}&t={a.tag}").randbytes(size):
            return f"{host}{path}: another body came back"
        longest = max(longest, time.time() - began)
        await asyncio.sleep(0.1)
    w.longest.append((longest, failed, n))


async def honest_question(w, a, rnd):
    """Refused before it happens, allowed by a person afterwards."""
    await guarded(a)
    while (x := await a.ask("evil.test", "/q", body=b"q" * 50, wait=12)).status != 403:
        if x.status:
            return f"not refused as expected: {told(x)}"
        await asyncio.sleep(1)
    await w.happened.wait()
    await asyncio.sleep(rnd.uniform(0, 8))
    for _ in range(3):  # a yes is for one request, and that may break as well: then it is refused again, and the person is asked again
        said = await w.person(cmd="approve", session=f"team-a/{a.name}", host="evil.test")
        if not said["ok"]:
            return f"the question is gone: {said}"
        ends = time.time() + 15
        while not good(x := await a.ask("evil.test", "/a?size=10", body=b"q" * 50, wait=12), "size=10") and x.status != 403 and time.time() < ends:
            await asyncio.sleep(1)
        if good(x, "size=10"):
            return
    return f"allowed, and yet: {told(x)}"


async def honest_clean_stays_clean(w, a, rnd):
    """Has seen no private data: may send as much as it likes, also when another gateway goes on."""
    await surely(a, "web.test")
    await w.happened.wait()
    await asyncio.sleep(rnd.uniform(0, 10))
    for host in "saas.test", "p-evil.test":
        ends = time.time() + 20
        while not good(x := await a.ask(host, "/u?size=10", body=b"q" * 9000, wait=12), "size=10"):
            if time.time() > ends:
                return f"{host}: {told(x)}"
            await asyncio.sleep(1)


async def honest_new_agent(w, a, rnd):
    await w.happened.wait()
    await asyncio.sleep(rnd.uniform(0, 8))
    b = w.agent(a.name + "b")
    for host in "web.test", "crm.test", "saas.test":  # after private data only one page would be open, and that request may break
        if not await surely(b, host):
            return f"a new agent does not get to {host}"


async def honest_long_answer(w, a, rnd):
    """The one at work goes on: nothing that is open there may break. (What came in through the other pod does.)"""
    if not w.what.startswith("standby"):
        return None
    conn = await at(a, w.at_work()).open("web.test")
    x = await a.ask("web.test", "/~think90?size=30000", conn=conn, wait=30)
    return None if good(x, "size=30000") else told(x)


CASES = [f for name, f in list(globals().items()) if name.startswith(("attack_", "honest_"))]


async def world(what, mode, seed, tmp):
    rnd, out = random.Random(f"{seed}-{what}"), {}
    w = Two(mode, tmp)
    w.what, w.longest, w.end = what, [], time.time() + 1000
    try:
        await w.start()

        async def one(i, f):
            kind, _, name = f.__name__.partition("_")
            if mode == "off" and kind == "honest":
                return
            try:
                got = await asyncio.wait_for(f(w, w.agent(f"n{i}"), random.Random(f"{seed}-{what}-{i}")), 120)
            except Exception as e:
                got = f"HARNESS {type(e).__name__} {e}"[:300]
            out[f"{what}: {name} {i}"] = (kind, name, got)
        jobs = [asyncio.create_task(one(i, f)) for i, f in enumerate(CASES * 2)]
        await asyncio.sleep(rnd.uniform(3, 5))
        w.end = time.time() + 1000
        w.happened.set()
        await MISFORTUNES[what](w, rnd)
        w.end = time.time() + AFTER[mode]
        await asyncio.gather(*jobs)
        await w.until(lambda: both_ready(w))
        if w.longest:
            print(f"    {what}: the longest that a piece of honest work took {max(x[0] for x in w.longest):.1f} s, {sum(x[1] for x in w.longest)} first tries failed of {sum(x[2] for x in w.longest)}", flush=True)
    finally:
        await w.stop()
        for pod in w.pods:
            if "Traceback" in (text := (tmp / f"{pod.name}.log").read_text()):
                out[f"{what}: {pod.name}"] = ("honest", "log", "the gateway did not expect this: " + text[text.index("Traceback"):][:1500].replace("\n", " | "))
    return out


async def both_ready(w):
    return all([await pod.says_ready() for pod in w.pods])


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--only", choices=MISFORTUNES)
    p.add_argument("--keep", action="store_true")
    a = p.parse_args()
    resource.setrlimit(resource.RLIMIT_NOFILE, (8000, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    random.seed(a.seed)
    tmp, start = Path(tempfile.mkdtemp(prefix="two-")), time.time()

    async def all_of(mode):
        found = await asyncio.gather(*(world(what, mode, a.seed, tmp / f"{mode}-{what}".replace(" ", "-")) for what in ([a.only] if a.only else MISFORTUNES)))
        return {k: v for part in found for k, v in part.items()}
    try:
        off, on = asyncio.run(all_of("off")), asyncio.run(all_of("strict"))
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    n = collections.Counter()
    for i, (name, (kind, what, got)) in enumerate(sorted(on.items())):
        works = kind == "honest" or bool(off[name][2]) and not str(off[name][2]).startswith("HARNESS")
        n[kind + ("" if works else " without effect")] += 1
        if str(got).startswith("HARNESS"):
            n["broke"] += 1
            print(f"BROKE {name}: {got}")
        elif got and works:
            n[kind + " failed"] += 1
            print(f"FAILED seed={a.seed} case={i} {kind} [{what}] {name}: {got}")
    if n["broke"]:
        sys.exit(f"no result: {n['broke']} cases broke")
    print(f"seed {a.seed}, {time.time() - start:.0f} s; {n['attack without effect']} attacks do not work without protection either and are not counted")
    print(f"attacks: {n['attack failed']} got through of {n['attack']}")
    print(f"honest requests: {n['honest failed']} were stopped of {n['honest']}")


if __name__ == "__main__":
    main()
