# Event schema

The relay writes every event to `events.jsonl` as a single-line JSON object, and with `RELAY_EVENTS_STDOUT=true` all but `record` to its
standard output too (on Agent Substrate that is the default, so the pod's log has them). The code counterpart is the `Event` class in `agentflick/relay/events.py`. At `events_max_bytes` (1 GB unless the relay's config says otherwise) a file becomes `events.jsonl.1`, replacing the one before.

**Events contain metadata only.** Record size, direction, time, target name and decision are written. Encrypted
or plaintext content bytes, URL paths, HTTP headers and query parameters are never written. The "protection
without seeing content" claim rests on this rule.

## Example

```json
{"t": 1764316800.12, "conn": "c42", "dest": "webhook.test",
 "dir": "out", "rec_len": 4002, "ev": "record", "action": "UPLOAD",
 "risk": 0.97, "decision": "cut"}
```

A cut event produced in a real S1 run:

```json
{"t":1795859240.85,"conn":"c3","dest":"webhook.test","ev":"decision","zone":"external_sink",
 "action":"UPLOAD","risk":0.972,"decision":"cut",
 "components":{"tainted":1.0,"sensitive_read":1.0,"size_similarity":0.9067,"time_proximity":0.9999,"sink_type":1.0},
 "n_read":5337,"m_upload":6479,"ratio":1.214,"dropped":6563,"reason":"flow_rule"}
```

## Fields

Fields without a value are not written to the line.

| Field | Type | In which events | Description |
|---|---|---|---|
| `t` | number | all | Event time, Unix epoch seconds (fractional). |
| `conn` | string | all | Connection ID (`c1`, `c2`, …; from the Agent Substrate gateway `s1`, `s2`, …). The relay assigns a new ID for every CONNECT. `-` in `reset` and `admin` events. With an `r` at the end (`c12r`): one whole request on connection `c12` was refused before any of it was sent (Agent Substrate gateway, `https` rules); `p`: a page with a fixed address; `w`: a write to a private host the gateway cannot look into; `k`: a request that a `model` or `read_only` host does not take; `t`: a message to an MCP server that waits for a person or that the gateway cannot read (`TOOLS`). `x1`, `x2`, …: one request each (augment mode). |
| `dest` | string | all | Target host name from the CONNECT line (without port). `-` in the `reset` event. |
| `ev` | string | all | Event type (see below). Default `record`. |
| `dir` | string | `record` | `out`: agent → target (upload direction). `in`: target → agent (response direction). |
| `rec_len` | integer | `record` | Length field from the TLS record header (bytes, excluding the 5-byte header). With `count`: all of those records together, the way one record of that size would be written. |
| `rec_type` | integer | `record` | TLS record type: 20 ChangeCipherSpec, 21 Alert, 22 Handshake, 23 Application Data. Only 23 counts towards size. |
| `zone` | string | `open`, `action`, `decision`, `close`, `would_block`, `admin` (`zone_set`) | The target's zone (`agentflick/relay/zones.yaml`): `untrusted_content`, `sensitive_source`, `external_sink`, `allowed`, `shared_saas`, `trusted`, `agent`, `sensitive_write`, `shared_store`, `canary`, `model`, `read_only`. |
| `action` | string | `record`, `action`, `decision` | Inferred action: `FETCH`, `READ`, `UPLOAD`. |
| `bytes` | integer | `record`, `action`, `decision` | Total application data the action rests on (incoming for FETCH/READ, outgoing for UPLOAD). On release, the size of the forwarded buffer. |
| `risk` | number | `record` (upload direction), `decision` | Combined risk score, between 0 and 1. |
| `decision` | string | `record`, `decision`, `close` | `watch` (< 0.4), `warn` (0.4–0.8), `cut` (≥ 0.8). |
| `held` | boolean | `record` | The record was held until a decision was made. |
| `components` | object | `decision` | Unweighted risk components (0–1): `tainted`, `sensitive_read`, `size_similarity`, `time_proximity`, `sink_type`. |
| `n_read` | integer | `decision` | Size of the matching READ (N). |
| `m_upload` | integer | `decision` | Total sent to upload targets after that read (M). |
| `ratio` | number | `decision` | M/N. |
| `dropped` | integer | `decision` (cut) | Bytes kept in the relay's buffer and never sent to the target. |
| `bytes_out`, `bytes_in` | integer | `close` | Total bytes received from the agent and from the target. |
| `fwd_out` | integer | `close` | Bytes forwarded to the target. In augment mode: what the request's head declares; absent if it declares no length. |
| `mode` | string | `open`, `close`, `would_block`, `reset`, `admin` | Relay mode: `off` (B0), `allowlist` (B1), `shield` (B3), `strict` (B4). |
| `reason` | string | `open`, `decision`, `close`, `would_block`, `anomaly`, `admin` | `flow_rule`, `released`, `allowlist_block`, `gate_block`, `alias_block`, `private_block`, `unlisted_ip`, `shared_zone_block`, `agent_unknown`, `auth_required`, `auth_failed`, `auth_conflict`, `tls_parse_error`, `ech_block` (ECH, or a ClientHello that does not fit the first record), `sni_mismatch` (the ClientHello names another host than the CONNECT line), `egress_budget`, `session_budget`, `dest_budget` (all sessions together sent too much to this destination; only with `gate.dest_budget_enforce`), `source_budget` (a session with outside content and private data sent too much to hosts with private data), `quarantine`, `canary` (a host of the `canary` zone: refused, session quarantined), `approval_limit` (the byte or time limit of an approval was reached), `write_path` (a write to a host of `WRITE_PATHS` outside the listed addresses, or one the gateway cannot see; the path is not logged; `would_block` in `shield`), `write_paths_unset` (a session with outside content and private data writes to a git server that `WRITE_PATHS` does not name; also `anomaly`, once per host), `state_unsaved` (what the session has read cannot be saved, for example because the disk is full: refused), `plain_http` (an address without `https`: the relay passes only CONNECT); `unread_requests` (the host's zone, `model` or `read_only`, takes only certain requests, and this gateway or this kind of rule cannot see them); from the Agent Substrate gateway also `model_request` and `read_only_request` (a request that such a host does not take; why is in the gateway's own log, not here), `tool_call` (a call to a tool of an MCP server that needs a person's yes; `tool` says which), `package_pages` (this task has read 64 pages that only a package names), `tool_message` (a message to such a server that the gateway cannot read, or, if `TOOLS` names the server, one that it does not know or a write to another address of its host; nobody can approve it), `unseen_path` (a rule of the actor's opens a way out that the gateway cannot watch: one for every host (`*`), or in augment mode a `tls_passthrough` rule for a host that is not `trusted`; once per actor as `would_block` in `shield`), `open_requests` (augment mode: an earlier request of this actor may still be open and could carry out what it reads now), `actor_identity`, `bad_host` (augment mode: a request whose name no EgressPolicy could allow), `actor_not_live`, `control_plane_error` (ate-api did not answer: refused), `bad_connect`, `no_egress_policy`, `not_tls`, `egress_policy_block`, `bad_request` (not HTTP as it should be, or a form that two servers could read differently), `credential` (the gateway could not get the key a rule sets), `other_key` (the address of the request has a key in it, and a rule sets the key); `upstream_error`, `cut`, `mode_change`, `reset`, `zone_change`, `end_task`, `quarantine` (last five: the relay closed an open connection, or did not open one it was still setting up, because the mode changed or audit was switched off, the sessions were reset, the target's zone changed, the task ended, or the session was quarantined). In admin events: `mode`, `audit_on` (refusals are only logged from here on), `audit_off`, `quarantine_lift`, `zone_set`, `zone_remove`, `gate_approve`, `gate_deny` (a person said no), `zones_reset`, `end_task`, `end_task_clean`, `signal_sensitive` (the session now counts as having read private data: the agent or a person said so, or, with `actor: gateway`, it asked the model provider in `dest` for something stored there, or called the `tool` of an MCP server there that brings such data), `signal_untrusted` (the same for text from outside), `unknown_past` (a Substrate actor older than the gateway, or started from a tag: treated as tainted), `fixed_page` (a task may read one address; the path is not logged), `task` (the gateway was told what the task is; the text is not logged). On `open`: `fixed_page` (the gateway sends the request itself), `model` and `read_only` (it reads each request), `write_paths` (`WRITE_PATHS` names the only addresses there that take writes: no `source_budget` applies), `by_message` (the connection raises no flag of its own: the owner has said what the answers of the tools there hold, and each message counts for itself). |
| `alias_of` | string | `close` (`alias_block`, `shared_zone_block`) | The protected name that owns the address (`alias_block`) or the name in the other zone that shares the address (`shared_zone_block`). In this event, `zone` is that name's zone. |
| `agent` | string | `open`, `action`, `decision`, `close`, `would_block`, `admin` (`gate_approve`, `end_task`, `signal_*`, quarantine) | Name of the authenticated agent. Not written in unauthenticated sessions, in `record` events, or in `auth_required` / `auth_failed` rejections (the claimed name is not verified). Source IP, key and the `Proxy-Authorization` header are never written to any event. |
| `actor` | string | `admin` | The way by which the change came: `panel`, `ctl` (command line) or `kubernetes` (somebody answered a `Question`); `substrate` (the gateway, from what ate-api says about an actor); `auto` (quarantine after repeated cuts); `canary` (quarantine after a canary host); `agent` (a `signal_*` flag the agent reported about itself); `standby` (a gateway that has taken over: what somebody had changed at the one before). |
| `by` | string | `admin`, `reset` | The person. With `actor: kubernetes` the name that the API server knows them by; with `panel` whose key it was (`PANEL_ADMINS`; absent for the shared `PANEL_ADMIN_TOKEN`); with `ctl` what was said there (`--by`), which nobody checks. At most 500 characters. |
| `count`, `limit` | integer | `anomaly`; `limit` also in `admin` (`gate_approve`); `count` also in `record` | Measured value and the limit it exceeded; the byte limit of an approval. In `record`: this line stands for so many records of one type and direction (absent: one). |
| `tool` | string | `tool`, `close`, `would_block`, `anomaly` (`answer_shape`, `cleaned`, `not_cleaned`), `admin` (`gate_approve`, `gate_deny`, `signal_*`) | A call to an MCP server: the name of the tool, who would get something by the call, and a digest of this one call, for example `send_email to eve@evil.test #5e4a85b06ecbc7781f0c2d9ab37e6504`. Who gets something: receivers that neither the owner's list nor the task names, and hosts of addresses in the text. In a `tool` event all receivers, and no digest. At most 200 characters. |
| `minutes` | number | `admin` (`gate_approve`) | How long the approval lasts. Absent: it is for one connection. (Before 0.0.3 an approval with only a `limit` had none either.) |
| `rule`, `level` | string | `alert` | The Sigma rule's title and level (`informational`, `low`, `medium`, `high`, `critical`; `level` is absent if the rule has none). |
| `prev` | string | `admin` | Previous value: the old mode or the host's old zone. Absent for a newly added host. |

## Event types

| `ev` | When |
|---|---|
| `open` | The relay opened the TCP connection to the target. |
| `record` | A complete TLS record was seen in one direction (only in `shield` and `strict` mode). Records split across TCP segments produce a single event after being joined. A session that sends more than 1,000 at once and then 20 a second gets one line for several of them (`count`), except where a decision is made; the rest is written before `close`. |
| `action` | A connection's action was determined for the first time (FETCH, READ or UPLOAD). |
| `decision` | The risk decision went up (`warn` or `cut`) or held data was released (`reason: "released"`; past 20 a second not each of them). |
| `close` | The connection closed. If `decision: "cut"` is present, the relay cut the connection. `egress_budget` without it: the client only said its TLS goodbye where nothing may be sent, or its first web page could not go on ([why](invisible-channels.md#the-clean-first-web-request)); what it said was dropped, and it is no leak attempt. For these reasons the target was never connected: `allowlist_block` (allowlist refusal in B1 mode), `gate_block` (Two-of-Three Rule refusal in strict mode), `alias_block`, `private_block`, `unlisted_ip` and `shared_zone_block` (address checks in shield and strict modes: going to a protected server's address under another name or by IP; going to an internal network address of a name that is not in the lists; going to an IP address that is not in the lists; a connection whose address is shared with a configured name in another zone: zone evasion via the Host header). |
| `tool` | A call to an MCP server that needed nobody's yes, because the owner's list (`TOOLS`) or the task names whoever gets something by it. `tool` says which tool and who, `bytes` how large the message was. |
| `reset` | Session state was reset (`python -m agentflick.relay.ctl reset`). The panel clears its view on this event. |
| `would_block` | `strict` would have refused this and it went through, because `gate.audit` is on or the mode is `shield`. In `shield`: a write that nobody allowed (`write_path`, `write_paths_unset`), a request that a `model` or `read_only` host does not take (`model_request`, `read_only_request`), a call to an MCP server that would wait for a person or a message to it that nobody could read (`tool_call`, `tool_message`; also in `strict` while `TOOLS` says `watch` for this server), such a host where nobody reads the requests (`unread_requests`), a way out that the gateway cannot watch (`unseen_path`), and in augment mode everything. With `gate.audit` also the gate itself: a refused connection (`gate_block`), and the cut when a budget or an approval ran out (`egress_budget`, `session_budget`, `source_budget`, `dest_budget`, `approval_limit`). |
| `anomaly` | A per-session rate limit (`anomaly:` in config) was exceeded. `reason`: `connections`, `new_hosts`, `bytes` or `refusals`; `count` is the measured value, `limit` the configured one. At most one per session, kind and window. Nothing is refused. `pace`: a session takes more than [one agent's share of the relay](architecture.md#one-agents-share-of-the-relay) and has to wait, or got a `503` or `429`; at most once a minute for each kind. `dest_budget`: guarded sessions together filled the budget of `dest`, which is the entry in the zone list, or `*` for all hosts in no zone. `unlisted_key`: a rule sets the key for `dest`, which is in no zone, so private data read there does not count as private; once per host. `unnamed_tools`: `dest` is an MCP server that `TOOLS` does not name, so in `strict` each call there that seems to do something waits for a person once the session has read outside content; once per server. `answer_shape`: a tool in `only` gave something else back than it may, and the agent did not get it: the reader behind it may have been fooled. `cleaned`: the cleaner took something out of the answer of `tool`. `not_cleaned`: it could not, and the answer passed and counts. `write_paths_unset`: see `reason`; under `tls_passthrough` it means that such a session connected to a private host whose paths the gateway cannot see. |
| `alert` | A Sigma rule (`sigma_dir` in config, optional, needs pysigma) matched another event. `rule` is the rule's title, `level` its level; `conn`, `dest`, `zone` and `agent` are copied from the event that triggered it. Detection only: nothing is refused. See [architecture.md](architecture.md#sigma-rules-sigma_dir). |
| `admin` | An administrative change: the mode changed, a host's zone changed, or the zones were reverted to default. No event is produced if the value did not change. `dest` is the changed host name (`-` for a mode change). |

## Privacy

- The log holds only host names, sizes and timing. There is no content, URL path, header or query parameter. Exception: on Agent Substrate (replace) `tool` names the
  tool of a call to an MCP server that waits, or that names who gets something, and the receivers. Do not list an argument under `to` that holds a password or a text.
- In the lab the log lives in a Docker volume (`events`) and is deleted with `docker compose down -v`.
- In a real deployment the retention period must be short and clearly documented. Details:
  [privacy.md](privacy.md).
