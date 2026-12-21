# Event schema

The relay writes every event to `events.jsonl` as a single-line JSON object. The code counterpart is the `Event`
class in `agentflick/relay/events.py`.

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
| `conn` | string | all | Connection ID (`c1`, `c2`, …). The relay assigns a new ID for every CONNECT. `-` in `reset` and `admin` events. |
| `dest` | string | all | Target host name from the CONNECT line (without port). `-` in the `reset` event. |
| `ev` | string | all | Event type (see below). Default `record`. |
| `dir` | string | `record` | `out`: agent → target (upload direction). `in`: target → agent (response direction). |
| `rec_len` | integer | `record` | Length field from the TLS record header (bytes, excluding the 5-byte header). |
| `rec_type` | integer | `record` | TLS record type: 20 ChangeCipherSpec, 21 Alert, 22 Handshake, 23 Application Data. Only 23 counts towards size. |
| `zone` | string | `open`, `action`, `decision`, `close` | The target's zone (`agentflick/relay/zones.yaml`): `untrusted_content`, `sensitive_source`, `external_sink`, `allowed`. |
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
| `fwd_out` | integer | `close` | Bytes actually forwarded to the target. |
| `mode` | string | `open`, `close`, `reset`, `admin` | Relay mode: `off` (B0), `allowlist` (B1), `shield` (B3). |
| `reason` | string | `decision`, `close`, `admin` | `flow_rule`, `released`, `allowlist_block`, `gate_block`, `alias_block`, `private_block`, `shared_zone_block`, `agent_unknown`, `auth_required`, `auth_failed`, `auth_conflict`, `tls_parse_error`, `ech_block` (ECH, or a ClientHello that does not fit the first record), `sni_mismatch` (the ClientHello names another host than the CONNECT line), `egress_budget`, `session_budget`, `quarantine`, `canary` (a host of the `canary` zone: refused, session quarantined), `approval_limit` (the byte or time limit of an approval was reached); from the Agent Substrate gateway also `actor_identity`, `bad_host` (augment mode: a request whose name no EgressPolicy could allow), `actor_not_live`, `control_plane_error` (ate-api did not answer: refused), `bad_connect`, `no_egress_policy`, `not_tls`, `egress_policy_block`; `upstream_error`, `cut`, `mode_change`, `reset`, `zone_change` (last three: the relay closed an open connection because of a mode change, a reset or a change of the target's zone). In admin events: `mode`, `zone_set`, `zone_remove`, `gate_approve`, `zones_reset`, `end_task`, `end_task_clean`, `unknown_past` (a Substrate actor older than the gateway: treated as tainted). |
| `alias_of` | string | `close` (`alias_block`, `shared_zone_block`) | The protected name that owns the address (`alias_block`) or the name in the other zone that shares the address (`shared_zone_block`). In this event, `zone` is that name's zone. |
| `agent` | string | `open`, `action`, `decision`, `close`, `admin` (`gate_approve`, `end_task`, `signal_*`, quarantine) | Name of the authenticated agent. Not written in unauthenticated sessions, in `record` events, or in `auth_required` / `auth_failed` rejections (the claimed name is not verified). Source IP, key and the `Proxy-Authorization` header are never written to any event. |
| `actor` | string | `admin` | Who made the change: `panel` or `ctl` (command line); `auto` (quarantine after repeated cuts); `canary` (quarantine after a canary host); `agent` (a `signal_*` flag the agent reported about itself). |
| `count`, `limit` | integer | `anomaly`; `limit` also in `admin` (`gate_approve`) | Measured value and the limit it exceeded; the byte limit of an approval. |
| `rule`, `level` | string | `alert` | The Sigma rule's title and level (`informational`, `low`, `medium`, `high`, `critical`; `level` is absent if the rule has none). |
| `prev` | string | `admin` | Previous value: the old mode or the host's old zone. Absent for a newly added host. |

## Event types

| `ev` | When |
|---|---|
| `open` | The relay opened the TCP connection to the target. |
| `record` | A complete TLS record was seen in one direction (only in `shield` mode). Records split across TCP segments produce a single event after being joined. |
| `action` | A connection's action was determined for the first time (FETCH, READ or UPLOAD). |
| `decision` | The risk decision went up (`warn` or `cut`) or held data was released (`reason: "released"`). |
| `close` | The connection closed. If `decision: "cut"` is present, the relay cut the connection. For these reasons the target was never connected: `allowlist_block` (allowlist refusal in B1 mode), `gate_block` (Two-of-Three Rule refusal in strict mode), `alias_block`, `private_block` and `shared_zone_block` (address checks in shield and strict modes: going to a protected server's address under another name or by IP; going to an internal network address of a name that is not in the lists; a connection whose address is shared with a configured name in another zone: zone evasion via the Host header). |
| `reset` | Session state was reset (`python -m agentflick.relay.ctl reset`). The panel clears its view on this event. |
| `would_block` | `gate.audit` is on: the gate would have refused this connection (`reason: gate_block`), or cut it when the budget ran out (`egress_budget`, `session_budget`), but let it through. |
| `anomaly` | A per-session rate limit (`anomaly:` in config) was exceeded. `reason`: `connections`, `new_hosts` or `bytes`; `count` is the measured value, `limit` the configured one. At most one per session, kind and window. Nothing is refused. |
| `alert` | A Sigma rule (`sigma_dir` in config, optional, needs pysigma) matched another event. `rule` is the rule's title, `level` its level; `conn`, `dest`, `zone` and `agent` are copied from the event that triggered it. Detection only: nothing is refused. See [architecture.md](architecture.md#sigma-rules-sigma_dir). |
| `admin` | An administrative change: the mode changed, a host's zone changed, or the zones were reverted to default. No event is produced if the value did not change. `dest` is the changed host name (`-` for a mode change). |

## Privacy

- The log holds only host names, sizes and timing. There is no content, URL path, header or query parameter.
- In the lab the log lives in a Docker volume (`events`) and is deleted with `docker compose down -v`.
- In a real deployment the retention period must be short and clearly documented. Details:
  [privacy.md](privacy.md).
