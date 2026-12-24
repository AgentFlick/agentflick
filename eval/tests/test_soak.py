"""The long run itself is started by hand or by eval/round.py. Here: does it notice what it is there to notice?"""

import asyncio

from eval import soak


def test_agents_work_and_nothing_goes_wrong(tmp_path):
    rows, wrong = asyncio.run(soak.run(0.05, 2, tmp_path))
    assert not wrong
    assert len(rows) == 10 and sum(r[1] for r in rows) > 50
    assert all(20 < r[5] < soak.MEMORY and r[6] > 10 for r in rows)  # it looked at the gateway, not at an empty process


def test_a_gateway_that_stops_is_noticed(tmp_path, monkeypatch):
    monkeypatch.setattr(soak, "GATEWAY", soak.GATEWAY.replace("asyncio.run(gateway.main())", "async def main():\n    await asyncio.wait([asyncio.ensure_future(gateway.main())], timeout=2)\n    sys.exit(3)\nasyncio.run(main())"))
    _, wrong = asyncio.run(soak.run(0.1, 2, tmp_path))
    assert "the gateway ended with 3" in wrong
