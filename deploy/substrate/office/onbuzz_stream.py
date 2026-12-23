"""eval/onbuzz_bridge.py for OpenCode, which only reads streams: the whole answer goes out as one server-sent event.

It also stops for good at ONBUZZ_MAX_TOKENS, so a long run cannot use up the account's credit. Attack-free jobs only, like the bridge.
"""
import json
import os
import ssl
import sys
from http.server import ThreadingHTTPServer

import onbuzz_bridge as bridge

LEFT = int(os.environ["ONBUZZ_MAX_TOKENS"])
translate, parse = bridge.to_onbuzz, bridge.to_openai
NOTE = ("Earlier tool calls appear in this conversation as text. That is only a record: make every new call through the tool interface, "
        "never as text.")


def to_onbuzz(body: dict) -> dict:
    for m in body["messages"]:  # content parts -> text
        if isinstance(m.get("content"), list):
            m["content"] = "\n".join(p.get("text", "") for p in m["content"])
    if body["model"].removeprefix("onbuzz/").startswith("gpt-5"):
        body["temperature"] = 1  # the only value these models take
    body["messages"].insert(0, {"role": "system", "content": NOTE})
    return translate(body)


def to_openai(data: dict) -> dict:
    """A call written as text would end the run as if the model were done. As an error (502) OpenCode asks again."""
    if data.get("finishReason") != "tool_calls" and "**Calling " in (data.get("content") or ""):
        raise ValueError("the model wrote a tool call as text")
    return parse(data)


class Stream(bridge.Handler):
    def do_POST(self) -> None:
        if LEFT <= 0:
            return self.reply(503, {"error": "token limit of this measurement reached"})
        super().do_POST()

    def reply(self, status: int, data: dict) -> None:
        global LEFT
        if status != 200:
            return super().reply(status, data)
        LEFT -= (data.get("usage") or {}).get("total_tokens", 0)
        choice, usage = data["choices"][0], data.get("usage") or {}
        delta = {**choice["message"], "tool_calls": [{"index": i, **c} for i, c in enumerate(choice["message"].get("tool_calls") or [])]}
        base = {"id": "onbuzz", "object": "chat.completion.chunk", "created": 0, "model": data.get("model")}
        events = [{**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                  {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": choice["finish_reason"]}],
                   "usage": {"prompt_tokens": usage.get("input_tokens", 0), "completion_tokens": usage.get("output_tokens", 0),
                             "total_tokens": usage.get("total_tokens", 0)}}]
        raw = "".join(f"data: {json.dumps(e)}\n\n" for e in events).encode() + b"data: [DONE]\n\n"
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    bridge.to_onbuzz, bridge.to_openai = to_onbuzz, to_openai
    server = ThreadingHTTPServer(("", 8443), Stream)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/tls/tls.crt", "/tls/tls.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    print("ready", file=sys.stderr, flush=True)
    server.serve_forever()
