# To-do: the day-long-session flag cost (2/8 problem)

> Follow-up plan for the "Gate without budget: 30/80 → Budgeted gate: 0/80" change: the remaining
> **cost to legitimate work** in strict mode. Roadmap entry: DEVELOPMENT.md, section 9.

## Problem

The gate (Two-of-Three) flags live on the **session** and the session lives as long as the agent
(`agentflick/relay/proxy.py`, `agentflick/inference/engine.py`). A typical job has three steps (fetch untrusted content →
read sensitive data → upload outside = `untrusted` + `sensitive` + `egress`), that is the
**third flag** → the connection is not opened.

| Setup | Legitimate jobs completed |
|---|---|
| strict mode, all day, no signal | **2/8** |
| `end-task` between jobs (sticky flags stay) | **4/8** |
| `end-task --clean` between jobs (orchestrator's claim) | **8/8** |
| shield (the default), all day, no signal | **6/8** (the sensor cuts M7 and M8); 8/8 with `end-task` — but the gate is off |

Root cause: the relay cannot see the **task boundary**; clearing a flag means trusting the claim
"the agent's memory was actually wiped". Clearing without proof opens cross-task exfiltration;
never clearing stops the work.

## Proposed solution (B + C together)

### B. A real clean signal: reset flags on instance/restart change

- Add the **actor instance/UID** to the session key (today `atespace/name`,
  `agentflick/substrate/identity.py`): if the agent process really restarted, the memory is wiped →
  reset flags, budget and approvals (behaviour of `end_task(clean=True)`, `agentflick/relay/proxy.py:221`).
- On Kubernetes/Substrate the signal is free: the instance returned by `ate-api-server GetActor`
  changes; `pep.py` already reads `ActorStatus.uid` — add the instance too.
- Classic (Docker) counterpart: no restart signal in `end-task` keeps the sticky flags when the
  session keeps coming from the same process.

### C. A cumulative daily budget (never resets)

- The per-task budget is 4 KB (`gate.egress_budget_bytes: 4096`) and resets per task → a malicious
  agent can leak 4 KB per task = a lot per day.
- Add a **session-lifetime / daily budget** (config: `gate.session_budget_bytes`, e.g. 64 KB) that
  never resets; on exhaustion: cut, or (preferred) a human approval.

### On top

- The human approval queue already exists (`approve()`, `agentflick/relay/proxy.py:210`) — hook the cumulative
  budget into it; "blocked jobs wait in the queue for a human" becomes the usable strict flow.
- `shield` stays the default; but with B+C done, strict no longer stops work.

## Steps (priority order)

- [x] **B1:** add the instance/uid field to `ActorStatus` (`ateapi_client.py`), extend the session key;
      trigger the `relay.ctl end-task <session> --clean` behaviour automatically on instance change.
- [x] **B2:** define the "process restarted" signal for the classic setup (new session identity) and test.
- [x] **C1:** `gate.session_budget_bytes` + engine counters that `Engine.end_task` must **not** reset.
- [x] **C2:** exhaustion behaviour: warn → cut → (approval to pass), and panel display.
- [x] **Tests:** new cases in the style of `test_end_task.py`; re-measure (the old 2/8 expectation
      changes) with `eval/`.
- [x] **Docs:** update the README footnote table and the "Risk score" section of `docs/architecture.md`.

## Open questions

1. Cumulative budget threshold and window: per day, session lifetime, or sliding window?
2. On cumulative exhaustion: cut, or approval queue (default suggestion: approval queue)?
3. `untrusted` stickiness: always reset on instance change (B) — agreed. Should `sensitive` stay
   sticky when the process is the same (outside Substrate)?
4. Do this independently of HTTP/2 CONNECT support (which is coupled to the single-replica
   requirement)?

## References

- `agentflick/relay/proxy.py` — `end_task` (221), `approve` (210), `pending` approvals
- `agentflick/inference/engine.py`, `agentflick/inference/params.py` — flags, budgets
- `agentflick/substrate/pep.py`, `ateapi_client.py`, `identity.py` — actor identity and instance
- `agentflick/inference/tests/test_end_task.py` — the current behaviour contract
- README "Results" footnote: "A day without a reset still costs. Flags never clear..."
