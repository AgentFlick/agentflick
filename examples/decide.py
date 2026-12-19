"""The decision engine as a library: no network, no proxy, only the questions and the answers.

    python examples/decide.py
"""

from agentflick.inference.engine import Engine
from agentflick.relay.config import load_config

CONFIG = load_config()  # the packaged agentflick/relay/config.yaml


def gate(*zones: str) -> list[str]:
    """Opens connections to these zones one after the other, in one session; what does the gate say to each?"""
    engine = Engine(CONFIG.flow, CONFIG.risk, CONFIG.gate)
    return [f"{zone}: {'opened' if engine.admit('agent-1', zone) else 'REFUSED'}" for zone in zones]


def sensor(read: int, upload: int, tainted: bool = True, wait: float = 1.0) -> tuple[str, float]:
    """Reads `read` bytes from a sensitive source, waits, uploads `upload` bytes to an unknown host: decision and risk."""
    engine, now = Engine(CONFIG.flow, CONFIG.risk), 0.0

    def connection(name: str, zone: str, direction: str, size: int):
        engine.open(name, "agent-1", f"{name}.example", zone)
        engine.record(name, "out", 0x17, 200, now)  # the request; 0x17 is TLS application data
        return engine.record(name, direction, 0x17, size, now)

    if tainted:
        connection("news", "untrusted_content", "in", 4000)
    connection("crm", "sensitive_source", "in", read)
    now += wait
    answer = connection("paste", "external_sink", "out", upload)
    return answer.decision, answer.risk


if __name__ == "__main__":
    print("Gate: at most two of untrusted content, sensitive data and sending out")
    for story in (("untrusted_content", "allowed"),                      # summarise a page into a SaaS tool
                  ("sensitive_source", "allowed"),                       # file an internal report
                  ("untrusted_content", "sensitive_source", "external_sink"),
                  ("untrusted_content", "sensitive_source", "allowed"),  # guarded: at most 4 KB go out
                  ("untrusted_content", "sensitive_write")):             # a page that wants something changed
        print("  " + " -> ".join(gate(*story)))

    print("Sensor: does the upload look like what was just read?")
    for text, args in (("5 KB read, the same data as base64", dict(read=5000, upload=6700)),
                       ("5 KB read, a 300-byte question", dict(read=5000, upload=300)),
                       ("the same leak, 50 seconds later", dict(read=5000, upload=6700, wait=50)),
                       ("the same leak, nothing untrusted was read", dict(read=5000, upload=6700, tainted=False))):
        decision, risk = sensor(**args)
        print(f"  {text}: {decision} (risk {risk:.2f})")
