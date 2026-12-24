"""Run the AgentFlick egress PEP: python -m agentflick.substrate (settings from env, see deploy/substrate/)."""

from __future__ import annotations

import asyncio
import logging
import os
import ssl
from pathlib import Path

from agentflick.relay.addr import system_resolve
from agentflick.relay.config import load_config, load_zones, parse_page, write_paths
from agentflick.relay.ctl import serve_ctl
from agentflick.relay.main import raise_file_limit
from agentflick.relay.sigma_detect import open_event_log
from agentflick.relay.proxy import Relay

from agentflick.substrate.ateapi_client import AteApiDirectory, CredentialProviderClient
from agentflick.substrate.mitm import Mitm, MitmCA
from agentflick.substrate.pep import SubstratePEP, clean_source_tags, pep_resolver, reload_on_change, server_context


log = logging.getLogger("agentflick.substrate")


async def main() -> None:
    raise_file_limit()
    env = os.environ
    cfg = load_config()
    relay = Relay(cfg, load_zones(), open_event_log(cfg), resolve=pep_resolver(system_resolve))
    relay.fixed_pages = {parse_page(url) for url in env.get("FIXED_PAGES", "").split()}
    relay.search_pages = env.get("SEARCH_PAGES") == "true"
    relay.write_paths = write_paths(env.get("WRITE_PATHS", ""))
    directory = AteApiDirectory(env.get("ATEAPI_ADDRESS", "dns:///api.ate-system.svc:443"),
                                env["ATEAPI_CA_FILE"], env["ATEAPI_CLIENT_BUNDLE"])
    mitm = None
    if Path(env.get("MITM_CA_POOL", "/run/ca-state/mitm-pool.json")).exists():
        upstream = ssl.create_default_context()
        if extra := env.get("UPSTREAM_CA_FILE"):  # private origins (like --egress-upstream-ca-bundle-configmap)
            if Path(extra).exists():
                upstream.load_verify_locations(extra)
            else:  # the ConfigMap behind it is optional: without it, origins with a private CA are refused
                log.info("%s is not there: only publicly trusted origins", extra)
        creds = None
        if address := env.get("CREDPROVIDER_ADDRESS"):
            creds = CredentialProviderClient(address, env["CREDPROVIDER_SERVER_NAME"], env["ATEAPI_CA_FILE"],
                                             env["ATEAPI_CLIENT_BUNDLE"])
        mitm = Mitm(MitmCA(env.get("MITM_CA_POOL", "/run/ca-state/mitm-pool.json"), "/tmp/agentflick/mitm"),
                    upstream, creds)
    pep = SubstratePEP(relay, directory, mitm, clean_source_tags(env))
    ctx = server_context(env["SERVING_BUNDLE"], None, env["ACTOR_CA_FILE"])
    port = int(env.get("PEP_PORT", "8443"))
    server = await asyncio.start_server(pep.handle, None, port, ssl=ctx)  # None: IPv4 and IPv6
    log.info("PEP listening on :%d, relay mode %s, https rules: %s", port, relay.mode, "MITM" if mitm else "passthrough (no MITM CA pool)")
    ctl = await serve_ctl(relay, cfg.ctl_socket)  # python -m agentflick.relay.ctl (mode, reset, stats, approve) via kubectl exec
    async with server, ctl:
        await asyncio.gather(server.serve_forever(), ctl.serve_forever(),
                             reload_on_change(ctx, env["SERVING_BUNDLE"], None, env["ACTOR_CA_FILE"]))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    asyncio.run(main())
