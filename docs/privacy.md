# Privacy note

This note explains which data AgentFlick processes and what to watch out for in a real deployment under a
data-protection law such as the GDPR (EU) or KVKK (Turkey). **This project gives no guarantee of compliance with
the GDPR, KVKK or any other data-protection law.** Compliance depends on the deploying organisation's
processes, privacy notices and legal assessment.

## What is processed

The relay processes network metadata only:

- Target host name (from the CONNECT line, for example `webhook.test`)
- TLS record type and length (the 5-byte cleartext header)
- Timestamp, connection ID, direction
- Inferred action, risk score and decision

## What is not processed

- Encrypted content is not decrypted. The relay has no access to any certificate or key (the `certs` and `ca`
  volumes are not mounted into the relay).
- Content bytes, URL paths, query parameters and HTTP headers are neither seen nor recorded.
- **Exception: Agent Substrate.** For a host with an `https` rule the gateway ends TLS, puts in the key and reads the whole request and
  answer. Next to Substrate's own gateway (augment) it gets the headers of every request. The event log still holds none of it.
  Only of a call to a tool of an MCP server does it hold the tool and who gets something by it, often a mail address: of each call that waits for a person, and of one
  that your list (`TOOLS`) or the task lets pass by its receivers. With `TOOLS='{"*": {"free": ["*"]}}'` it does so only for the servers you name. The text of a task that you tell the gateway (`ctl task`) is in its memory, and in that of the second gateway, until the task ends, and in no log. The person who decides
  about a call also sees each argument, up to 1,000 characters of it, which are in memory until then, and in the cluster as an object (`Question`).
- The incident report contains metadata only. It shows *how much* someone tried to exfiltrate and *where to*,
  not *what*.

## Fields that may be personal data

- **Agent name or source IP address.** A session is known by the agent's name, or by its IP address if the agent has no identity (the lab).
  Names are in the event log, addresses never are. The file of `RELAY_SESSIONS_STATE` (on in the production setup) and the relay's own
  program log can hold both.
- **Who said yes or no** ([`by`](event-schema.md)): the name of the person in Kubernetes, or that of their key in the panel. It is in the event log on purpose, as the record of who allowed what.
- **Host names.** A host name on its own is not personal data, but which services an employee's agent connects
  to can reveal information indirectly.

## What leaves the machine

Nothing, unless you turn it on: `PANEL_WEBHOOK_URL` sends agent and host names to a chat service, `PANEL_OTLP_ENDPOINT` the whole event log to
a collector. On Agent Substrate the pod's own log has the events too (all but `record`), and goes wherever your cluster sends its logs; `RELAY_EVENTS_STDOUT` in the
manifest switches that off.

## Data minimisation and retention

- In the lab the event log lives in a Docker volume (`events`) and is removed completely with
  `docker compose down -v`.
- In a real deployment the retention period must be short (for example 7–30 days for incident review). The
  period and its justification must be stated clearly in the organisation's policy.
- `record` events are detailed and voluminous. For long-term retention, keeping only `action`, `decision` and
  `close` events is recommended.
- Access to the log must be limited to the security team. The panel is exposed only on `127.0.0.1`.

## Lab data

All records in `lab/tools/data/customer_list.csv` are made up. Email addresses use the `sample.test` domain and
phone numbers use the fictional `555` prefix. They have no connection to real people.
