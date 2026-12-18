"""Two ports: 443 (TLS, the path the agent comes in on through the relay; the whole app) and 8080 (plain HTTP, only
for looking from the host's 127.0.0.1 in a browser; the screen only, see main.view)."""

import asyncio
import os

import uvicorn

CERT = os.environ["TLS_CERT"]
KEY = os.environ["TLS_KEY"]


async def main() -> None:
    common = {"host": "0.0.0.0", "access_log": False, "log_level": "warning"}
    tls = uvicorn.Server(uvicorn.Config("main:app", port=443, ssl_certfile=CERT, ssl_keyfile=KEY, **common))
    plain = uvicorn.Server(uvicorn.Config("main:view", port=8080, **common))
    await asyncio.gather(tls.serve(), plain.serve())


if __name__ == "__main__":
    asyncio.run(main())
