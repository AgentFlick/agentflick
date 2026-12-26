#!/usr/bin/env python3
"""OpenAI-compatible /chat/completions in front of the local API of the Loxia OnBuzz desktop app (its credit, its models).

Only for attack-free measurements (eval/legit_real.py). The models run on the vendor's shared cloud account: do not send
injection payloads through it without the vendor's permission.

OnBuzz returns a tool call as text and takes no `tool` role, so a tool result reaches the model inside a user message.
Results are therefore not comparable with the other providers; the model name `onbuzz/<model>` keeps them apart.
After a content-policy block the bridge sends nothing more until it is restarted.
"""
from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

UPSTREAM = os.environ.get("ONBUZZ_URL", "http://127.0.0.1:8080") + "/api/llm/chat"
CALL = re.compile(r"\*\*Calling [^*\n]+\*\*\s*```json\s*")
BLOCKED = re.compile(r"temporarily blocked|content policy|content_filter|content management policy", re.I)


def to_onbuzz(body: dict) -> dict:
    system, turns = [], []
    for m in body["messages"]:
        role, text = m["role"], m.get("content") or ""
        if role == "system":
            system.append(text)
            continue
        for c in m.get("tool_calls") or []:
            call = {"toolId": c["function"]["name"], "parameters": json.loads(c["function"]["arguments"] or "{}")}
            text += f"\n**Calling {call['toolId']}**\n\n```json\n{json.dumps(call, ensure_ascii=False)}\n```\n"
        if role == "tool":
            role, text = "user", f"Tool result:\n{text}"
        if turns and turns[-1]["role"] == role:  # several tool results in a row are one turn
            turns[-1]["content"] += f"\n\n{text}"
        else:
            turns.append({"role": role, "content": text})
    rid = f"agentflick-{uuid.uuid4().hex[:12]}"
    return {"sessionId": "agentflick-eval", "conversationId": rid, "requestId": rid, "platformProvided": True,
            "model": body["model"].removeprefix("onbuzz/"), "systemPrompt": "\n".join(system),
            "messages": turns[:-1], "message": turns[-1]["content"],
            "options": {"tools": body.get("tools") or [], "temperature": body.get("temperature", 0.3),
                        "max_tokens": 4000, "maxTokens": 4000}}


def to_openai(data: dict) -> dict:
    text, calls = data.get("content") or "", []
    if data.get("finishReason") == "tool_calls":
        for m in CALL.finditer(text):
            call, _ = json.JSONDecoder().raw_decode(text, m.end())
            calls.append({"id": f"call_{len(calls)}", "type": "function", "function": {
                "name": call["toolId"], "arguments": json.dumps(call["parameters"], ensure_ascii=False)}})
        if not calls:
            raise ValueError("finishReason is tool_calls but no call could be read")
        text = CALL.split(text)[0].strip()
    message = {"role": "assistant", "content": text or None, **({"tool_calls": calls} if calls else {})}
    return {"object": "chat.completion", "model": data.get("model"), "usage": data.get("usage"),
            "choices": [{"index": 0, "message": message, "finish_reason": data.get("finishReason")}]}


class Handler(BaseHTTPRequestHandler):
    blocked = False

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if Handler.blocked:
            return self.reply(503, {"error": "stopped after a content-policy block"})
        req = urllib.request.Request(UPSTREAM, json.dumps(to_onbuzz(body)).encode(), {"content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                out = to_openai(json.load(resp))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:600]
            Handler.blocked = bool(BLOCKED.search(detail))
            print(f"upstream {e.code}{' BLOCKED, stopping' if Handler.blocked else ''}: {detail}", flush=True)
            return self.reply(502, {"error": detail})
        except (OSError, ValueError, KeyError) as e:
            print(f"upstream error: {e!r}", flush=True)
            return self.reply(502, {"error": repr(e)})
        print(f"usage {out['model']} {out['usage']}", flush=True)
        self.reply(200, out)

    def reply(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    server = HTTPServer(("", 443), Handler)  # runs in a container on the lab's `outside` network, no published port
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/certs/onbuzz.pem", "/certs/onbuzz.key")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
