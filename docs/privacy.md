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
- The incident report contains metadata only. It shows *how much* someone tried to exfiltrate and *where to*,
  not *what*.

## Fields that may be personal data

- **Source IP address.** The relay identifies a session by the agent's IP address (single-agent assumption). The
  IP address is not written to the event log; it is held in memory only, as a session key.
- **Host names.** A host name on its own is not personal data, but which services an employee's agent connects
  to can reveal information indirectly.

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
