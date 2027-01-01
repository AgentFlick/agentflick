"""Run the AgentFlick egress PEP: python -m agentflick.substrate (settings from env, see deploy/substrate/)."""

from __future__ import annotations

import asyncio
import logging
import os
from functools import partial
from pathlib import Path

from agentflick.relay.addr import system_resolve
from agentflick.relay.config import load_config, load_zones, parse_page, write_paths
from agentflick.relay.ctl import answer, serve_ctl
from agentflick.relay.main import raise_file_limit
from agentflick.relay.sigma_detect import open_event_log
from agentflick.relay.proxy import Relay
from agentflick.relay.tool_door import split, tool_doors

from agentflick.substrate.ateapi_client import AteApiDirectory, CredentialProviderClient
from agentflick.substrate.mitm import Mitm, MitmCA, upstream_context
from agentflick.substrate.pep import Fresh, SubstratePEP, clean_source_tags, pep_resolver, places, server_context
from agentflick.substrate.standby import Standby

log = logging.getLogger("agentflick.substrate")


async def main() -> None:
    raise_file_limit()
    env = os.environ
    cfg = load_config()
    doors = tool_doors(env.get("TOOLS", ""))
    relay = Relay(cfg, split(env.get("SPLIT", ""), load_zones(), cfg.gate, "shared_store", doors), open_event_log(cfg), resolve=pep_resolver(system_resolve))
    relay.fixed_pages = {parse_page(url) for url in env.get("FIXED_PAGES", "").split()}
    relay.search_pages, relay.package_pages = env.get("SEARCH_PAGES") == "true", env.get("PACKAGE_PAGES") == "true"
    relay.write_paths, relay.tools = write_paths(env.get("WRITE_PATHS", "")), doors
    api = env.get("ATEAPI_ADDRESS", "dns:///api.ate-system.svc:443"), env["ATEAPI_CA_FILE"], env["ATEAPI_CLIENT_BUNDLE"]
    bundle, actor_ca = env["SERVING_BUNDLE"], env["ACTOR_CA_FILE"]
    ctx = Fresh(lambda: server_context(bundle, None, actor_ca), bundle, actor_ca)
    followed, mitm = [ctx], None
    if Path(pool := env.get("MITM_CA_POOL", "/run/ca-state/mitm-pool.json")).exists():
        extra = env.get("UPSTREAM_CA_FILE", "")  # private origins (like --egress-upstream-ca-bundle-configmap)
        ca, upstream = Fresh(lambda: MitmCA(pool), pool), Fresh(lambda: upstream_context(extra), extra)
        upstream_h2 = Fresh(lambda: upstream_context(extra, ("h2", "http/1.1")), extra)
        followed += [ca, upstream, upstream_h2]
        creds = None
        if address := env.get("CREDPROVIDER_ADDRESS"):
            creds = CredentialProviderClient(address, env["CREDPROVIDER_SERVER_NAME"], env["ATEAPI_CA_FILE"],
                                             env["ATEAPI_CLIENT_BUNDLE"])
        mitm = Mitm(ca, upstream, creds, upstream_h2=upstream_h2)
    port, clean = int(env.get("PEP_PORT", "8443")), clean_source_tags(env)
    standby = Standby(env, port, cfg.ctl_socket)
    texts = await standby.turn()  # up to here every mistake in the settings has shown itself, and from here on this gateway sees what the actors do
    for file in followed:
        file.look()
    relay.most_open = places()
    pep = SubstratePEP(relay, AteApiDirectory(*api), mitm, clean)
    standby.begin(relay, pep.activations, texts)
    server = await asyncio.start_server(pep.handle, None, port, ssl=ctx, reuse_port=standby.pair is not None)  # None: IPv4 and IPv6
    log.info("PEP listening on :%d, relay mode %s, https rules: %s, open at the same time for each actor: %d", port, relay.mode,
             "MITM" if mitm else "passthrough (no MITM CA pool)", relay.most_open)
    ctl = await serve_ctl(partial(answer, relay), cfg.ctl_socket)  # python -m agentflick.relay.ctl (mode, reset, stats, approve) via kubectl exec
    standby.open(server.close)
    async with ctl:
        await asyncio.gather(ctl.serve_forever(), *(f.follow() for f in followed))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    asyncio.run(main())
