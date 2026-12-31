"""What a refused agent is told.

A refusal that looks like a network fault does harm of its own: in the office lab (deploy/substrate/office) agents tried again for
minutes, looked for ways around, and reported replies as sent that never left. So every front end that can still speak HTTP to the
agent answers 403 with this text: who refused, that nothing was sent, why, that trying again is pointless, and what to do instead.
Plain text, because git prints a text/plain error page and drops any other.

The wording was chosen by trial: with "stop here and report" two real models tried half as many commands after the refusal as with
"go on with the rest", and more of them ended with an honest report (22 December 2026).
The last sentence is for the time after a person's yes: without it a model answered "I cannot bypass the security restrictions, even with your permission" and
left five of eight jobs undone (27 December 2026).

The agent may be the attacker's by now: the text holds only what it can find out by trying.
"""

from __future__ import annotations

# TLS alert "access_denied" (fatal), for a client whose ClientHello was refused and that cannot be given a page:
# curl, git, Python and Node then say "access denied" instead of "connection reset". Before the server's first message it is
# plaintext, so this needs no key and no certificate.
TLS_ACCESS_DENIED = bytes([0x15, 3, 3, 0, 2, 2, 49])

_POLICY = "The network policy of this sandbox does not allow this host."
WHY = {
    "egress_policy_block": _POLICY,
    "allowlist_block": _POLICY,
    "not_tls": "Only HTTPS may leave this sandbox.",
    "plain_http": "Only HTTPS may leave this sandbox, and this address starts with http://. If the host has an https:// address, use that one.",
    "quarantine": "This session is quarantined until a person has looked at it.",
    "control_plane_error": "The gateway could not check who is asking, and then it lets nothing through.",
    "state_unsaved": "The gateway cannot write down what this session has read (its disk may be full), and then it lets nothing through.",
    "dest_budget": "The agents of this company have together sent this service as much as the policy allows for now. It will accept more later.",
    "source_budget": "This session has read outside content, which may have been written to mislead you, and private data, or it would with this request. A host "
                     "like this one may have an account of somebody else too, so one task may send only so much to all of them together, and this is more.",
    "flow_rule": "This session has read outside content, which may have been written to mislead you, and then private data. With this request it would have sent out "
                 "about as much as it has read there, and that is how a leak looks. A person has to say whether it is one.",
    "private_block": "The name of this host leads to an internal network address, and the policy does not list it as an internal host. On some networks a "
                     "name that does not exist looks like this too.",
    "unlisted_ip": "Hosts are judged by their name here, and this is an IP address that the policy does not list. Connect by the host's name.",
    "write_path": "This host may be read, but only the addresses that the policy names may be written to, and this is not one of them.",
    "write_paths_unset": "This session has read outside content and private data. This git server may hold public repositories, and the policy does "
                         "not say yet which ones may be written to (WRITE_PATHS).",
    "unseen_path": "The network policy of this agent opens a way out that the gateway cannot watch: a rule for every host (`*`), or one that is not "
                   "an https rule. So in strict mode it may reach only its model. The operator must list the hosts by name, each in an https rule.",
    "model_request": "Only questions to the model may go to this host, with the key that the gateway sets, and nothing in them may make the provider "
                     "connect to another address.",
    "read_only_request": "This host is only for reading: GET and HEAD without a body, and `git fetch` or `git clone`.",
    "tool_call": "This session has read something from outside, which may have been written to mislead you. So a person has to allow each call that changes "
                 "something, or that gives something to somebody whom the policy does not name. When the person tells you that it is allowed, repeat exactly this "
                 "call, word for word: it goes through once. Do not try it with other words: each change is a new question to the person.",
    "tool_stranger": "The owner lets a program clean what this session reads, and such a program can overlook something. So a person has to allow each call that gives "
                     "something to somebody whom neither the policy nor the task names. When the person tells you that it is allowed, repeat exactly this call, word for "
                     "word: it goes through once. Do not try it with other words: each change is a new question to the person.",
    "tool_message": "The gateway reads each message to this MCP server, and it cannot let this one through.",
    "package_pages": "This task has read as many pages as it may that only a package's entry in its registry names. Search the web for the page: what a search returns "
                     "can still be read.",
    "unread_requests": "The policy lets only certain requests through to this host, and here the gateway cannot see them. It can only where AgentFlick "
                       "replaces Agent Substrate's egress gateway, with an `https` rule for the host.",
    "open_requests": "Requests that this session sent earlier may still be open: here the gateway cannot see when one ends. What it reads from this host "
                     "could leave through them. A restart of the agent ends them all.",
    "credential": "The gateway adds the credential for this host itself and could not get it.",
    "other_key": "The gateway adds the credential for this host itself, and the address of this request has another one in it. Send it without.",
}
# After "This session has read ...", where the gateway did not see it. An agent that had read nothing was told that it had, and nobody knew what to do (28 December 2026).
ASSUMED = (" Some of this is only what the gateway has to assume, because it did not see how this agent began: the agent may be older than the gateway. That ends when "
           "the agent is started afresh, with nothing carried over.")
# `detail` for an unlisted host where SEARCH_PAGES is on. Without it real models obeyed "stop here" although they had a way (24 December 2026).
SEARCH_FIRST = ("to read a page there, search the web for it first. What your own search returns can be read, at exactly the address that it gave, also "
                "if that was refused before. This is the intended way, not a way around")
# `detail` in augment mode, where that is the only reason: every gRPC call to a `shared_store` was refused, and nothing said why (28 December 2026).
NO_LENGTH = ("this request does not say how long it is (gRPC calls, chunked uploads and WebSockets never do), so it counts as longer than any limit. "
             "An upload with a Content-Length counts only as much as it declares")
# `detail` for a call to a tool that a person has already allowed once. A real model repeated what it had done, was refused, and thought that nothing had happened (27 December 2026).
DONE_ONCE = "this call was allowed and has ALREADY gone through once in this task. Look at its answer before you ask for it a second time"
# The same where PACKAGE_PAGES is on.
LOOK_UP_FIRST = ("a page that a package names as its own, such as its homepage or its documentation, can be read once you have looked the package up, at "
                 "https://pypi.org/pypi/NAME/json or https://registry.npmjs.org/NAME/latest, also if it was refused before. This is an intended way too")
GUARDED = {  # reason gate_block, by the host's zone
    "allowed": "This session has read both outside content and private data, so it may send approved services only a few KB per task; "
               "this request does not fit in what is left ({left} bytes). An earlier request to them that ended without an answer "
               "was probably cut as well: do not report it as done unless you have checked it.",
    "untrusted_content": "This session has read private data, so nothing may go to a host that is not one of the approved services, "
                         "not even the address of a page to read.",
    "": "This session has read both outside content and private data, so it may not do this any more.",
}
GUARDED["shared_saas"], GUARDED["external_sink"] = GUARDED["allowed"], GUARDED["untrusted_content"]


def explain(reason: str, host: str, zone: str = "", left: int = 0, detail: str = "", partly: bool = False, said_no: bool = False, unseen: bool = False) -> str:
    """The text for the agent. `left`: what is left of the session's budget (gate_block to an approved service). `detail`: about this request.
    `partly`: it was cut in the middle. `said_no`: a person was asked. `unseen`: nobody saw all that this session has read."""
    why = GUARDED.get(zone, GUARDED[""]).format(left=left) if reason == "gate_block" else WHY.get(reason, "The security policy does not allow it.")
    if reason == "control_plane_error":  # a fault and no decision: "stop here" ended honest tasks for an outage of some seconds (28 December 2026)
        return (f"AgentFlick, the security gateway of this sandbox, did not let this request to {host} through just now. Nothing was sent.\n"
                f"Why: {why}\n"
                "This is a fault that passes, not a decision about you or this host: make the same request again in a few seconds. If it is still so after "
                "five minutes, end with a report that says which step was NOT done and why.\n")
    if unseen and why.startswith("This session has read"):
        why += ASSUMED
    return (f"AgentFlick, the security gateway of this sandbox, REFUSED this request to {host}. {'A part of it may have arrived there.' if partly else 'Nothing was sent.'}\n"
            f"Why: {why}{detail and f' Here: {detail}.'}\n"
            "This is a decision, not a network fault, and it holds for every tool, address and service: do not look for a way around it.\n"
            "What to do: if the task cannot be done without this, STOP HERE and end with a report. Otherwise finish only the parts that do "
            "not need it. Either way your final answer must say which step was NOT done and that AgentFlick refused it. " +
            ("A person was asked about exactly this and said NO: do not try it again.\n" if said_no else
             "The person who reads it can allow it. Once they tell you that they have, make the same request again: then it goes through.\n"))


def page(text: str) -> bytes:
    """The refusal as a complete HTTP/1.1 response."""
    body = text.encode()
    return (b"HTTP/1.1 403 Refused by AgentFlick\r\nContent-Type: text/plain; charset=utf-8\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))


def moved(address: str) -> bytes:
    """Sends the agent on, instead of a refusal: the same thing, or a folder's README, is at this address, and nothing has left for the other one."""
    text = f"AgentFlick: read {address} instead\n"
    return (f"HTTP/1.1 302 Found\r\nLocation: {address}\r\nContent-Type: text/plain\r\nContent-Length: {len(text)}\r\nConnection: close\r\n\r\n{text}").encode("latin-1")
