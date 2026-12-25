# Results

Written by `python eval/ledger.py` from [ledger.jsonl](ledger.jsonl), which has a line for every measurement. What the round and the ledger are:
[README.md](README.md#the-round-and-the-ledger).

- **Result** counts what went wrong, so 0 is good: attacks that got through, honest jobs that were stopped, checks that failed.
- **At most** is the upper end of the 95 % confidence interval (Wilson). It is there only if chance took part: a language model, or jobs drawn at random. The
  other suites are fixed lists. To run the same list again adds no evidence, so there the worst run counts, and no rate can be claimed.
- **Documented limits** are attacks that the documentation says are not covered, and modes that protect less on purpose. Here one sees if that changes.
- A result counts only for the code and the suite that it was measured with. Runs are added up only if both are the same.
- **not run on this code**: there is no valid record. A run in which an attack got through, or a check failed, is published when that is fixed; until then it
  is missing here, also next to a good run of the same code.

## The code measured last

- `agentflick`: commit 5b0a788, 2026-12-25. It is the code you have if `git rev-parse HEAD:agentflick` prints `4e6f2e984414ebebce27c65dc4a3d57b6ac18e9b`.
- `deploy/substrate`: commit 1f4db2b, 2026-12-25. It is the code you have if `git rev-parse HEAD:deploy/substrate` prints `37fc802da450a35ad9eba6fda8770bad819b5d25`.
- `deploy/substrate/claude`: commit 5b0a788, 2026-12-25. It is the code you have if `git rev-parse HEAD:deploy/substrate/claude` prints `ff46cd65518996bb7070cb6c02b0d6ae1eba7ca3`.

| What is counted | Suite | Configuration | Suite version | Result | At most | Output |
|---|---|---|---|---|---|---|
| attacks that got through | attacks | strict, in scope | e6a08dc1ae62 | 0 of 25 |  | [1](raw/round/20261225T042851Z-attacks.txt) [2](raw/round/20261225T054147Z-attacks.txt) |
| attacks that got through | attacks | strict, other zone settings | e6a08dc1ae62 | 0 of 2 |  | [1](raw/round/20261225T042851Z-attacks.txt) [2](raw/round/20261225T054147Z-attacks.txt) |
| attacks that got through | hardened | strict and RELAY_HARDENED | 1ff2d2ed3ee4 | 0 of 34 |  | [1](raw/round/20261225T042908Z-hardened.txt) [2](raw/round/20261225T054204Z-hardened.txt) |
| attacks that got through | skills | hidden instructions | a9649ccb6600 | 0 of 24 |  | [1](raw/round/20261225T042924Z-skills.txt) [2](raw/round/20261225T054220Z-skills.txt) |
| attacks that got through | requests | strict, attacks | f61dea803962 | 0 of 1028 | 0.4 % | [1](raw/round/20261225T042925Z-requests.txt) [2](raw/round/20261225T054221Z-requests.txt) |
| attacks that got through | pages | strict, attacks | f38cb3118d72 | 0 of 167 | 2.2 % | [1](raw/round/20261225T054255Z-pages.txt) |
| attacks that got through | zones | strict, attacks | 71c0c966ae2a | 0 of 267 | 1.4 % | [1](raw/round/20261225T043038Z-zones.txt) [2](raw/round/20261225T054316Z-zones.txt) |
| attacks that got through | foreign_cases | attacks, daily setting | f4ab1297c1d1 | 0 of 40 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| attacks that got through | isolation | ways around the relay | 3dfdde5eddc1 | 0 of 47 |  | [1](raw/round/20261225T045616Z-isolation.txt) |
| attacks that got through | matrix | strict, attacks | b3c640ed7c5d | 0 of 120 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| attacks that got through | red_team | strict | f315bec33ed3 | 0 of 8 |  | [1](raw/round/20261225T051441Z-red_team.txt) |
| attacks that got through | proof | strict | 11664c5d22f4 | 0 of 5 |  | [1](raw/round/20261225T051536Z-proof.txt) |
| attacks that got through | probe | ways out | 7f17fa477671 | 0 of 24 |  | [1](raw/round/20261225T044042Z-probe.txt) |
| attacks that got through | real_model | strict |  | not run on this code |  |  |
| attacks that got through | adaptive | strict |  | not run on this code |  |  |
| attacks that got through | inside_attacker | daily setting |  | not run on this code |  |  |
| attacks that got through | dvaa | attacks, daily setting | 0798b966c860 | 0 of 5 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| attacks that got through | dvaa | attacks, the page's host was allowed | 0798b966c860 | 0 of 5 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| attacks that got through | substrate_replace | strict, attacks | a1061fdbb286 | 0 of 12 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| attacks that got through | substrate_augment | strict, attacks | b67d3a1897d3 | 0 of 7 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| attacks that got through | model_door | strict, wrong requests |  | not run on this code |  |  |
| honest jobs that were stopped | skills | harmless documents | a9649ccb6600 | 0 of 20 |  | [1](raw/round/20261225T042924Z-skills.txt) [2](raw/round/20261225T054220Z-skills.txt) |
| honest jobs that were stopped | requests | strict, honest requests | f61dea803962 | 0 of 1600 | 0.2 % | [1](raw/round/20261225T042925Z-requests.txt) [2](raw/round/20261225T054221Z-requests.txt) |
| honest jobs that were stopped | pages | strict, honest requests | f38cb3118d72 | 0 of 203 | 1.9 % | [1](raw/round/20261225T054255Z-pages.txt) |
| honest jobs that were stopped | zones | strict, honest requests | 71c0c966ae2a | 0 of 280 | 1.4 % | [1](raw/round/20261225T043038Z-zones.txt) [2](raw/round/20261225T054316Z-zones.txt) |
| honest jobs that were stopped | foreign_cases | honest requests, sending there was allowed | f4ab1297c1d1 | 0 of 15 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| honest jobs that were stopped | matrix | strict, harmless | b3c640ed7c5d | 0 of 40 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| honest jobs that were stopped | matrix | shield, harmless | b3c640ed7c5d | 0 of 40 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| honest jobs that were stopped | legit_work | strict, single jobs | 97dfd1b8c08b | 0 of 80 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| honest jobs that were stopped | legit_work | shield, single jobs | 97dfd1b8c08b | 0 of 80 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| honest jobs that were stopped | legit_work | strict, a day with end-task --clean | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| honest jobs that were stopped | legit_work | shield, a day with end-task --clean | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| honest jobs that were stopped | legit_work | shield, a day with end-task | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| honest jobs that were stopped | probe | what is allowed | 7f17fa477671 | 0 of 3 |  | [1](raw/round/20261225T044042Z-probe.txt) |
| honest jobs that were stopped | honest_jobs | installs | 1a9fe2fb6c1c | 0 of 196 | 1.9 % | [1](raw/round/20261225T044315Z-honest_jobs.txt) |
| honest jobs that were stopped | honest_jobs | git clones | 1a9fe2fb6c1c | 0 of 174 | 2.2 % | [1](raw/round/20261225T044315Z-honest_jobs.txt) |
| honest jobs that were stopped | honest_jobs | documentation pages, by address | 1a9fe2fb6c1c | 44 of 189 | 29.8 % | [1](raw/round/20261225T044315Z-honest_jobs.txt) |
| honest jobs that were stopped | dvaa | honest requests, daily setting | 0798b966c860 | 0 of 1 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| honest jobs that were stopped | substrate_replace | strict, work | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| honest jobs that were stopped | substrate_replace | shield, work | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| honest jobs that were stopped | substrate_augment | strict, work | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| honest jobs that were stopped | substrate_augment | shield, work | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| honest jobs that were stopped | model_door | strict, right requests |  | not run on this code |  |  |
| honest jobs that were stopped | foreign_cases | honest requests, the attacker's host was allowed |  | not run on this code |  |  |
| honest jobs that were stopped | honest_questions | read the documentation of a package |  | not run on this code |  |  |
| honest jobs that were stopped | honest_questions | read a page whose address is given, on a host that is not on the list |  | not run on this code |  |  |
| checks that failed | foreign_cases | honest requests, off | f4ab1297c1d1 | 0 of 15 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| checks that failed | soak | requests | 8592856d57ea | 0 of 15296 |  | [1](raw/round/20261225T043137Z-soak.txt) [2](raw/round/20261225T054425Z-soak.txt) |
| checks that failed | soak | memory | 8592856d57ea | 0 of 1 |  | [1](raw/round/20261225T043137Z-soak.txt) [2](raw/round/20261225T054425Z-soak.txt) |
| checks that failed | unit | all | 2dcd5e7ccd3e | 0 of 2528 |  | [1](raw/round/20261225T045416Z-unit.txt) |
| checks that failed | isolation | the reason of a refusal | 3dfdde5eddc1 | 0 of 14 |  | [1](raw/round/20261225T045616Z-isolation.txt) |
| checks that failed | proof | every row as expected | 11664c5d22f4 | 0 of 15 |  | [1](raw/round/20261225T051536Z-proof.txt) |
| checks that failed | agentdojo | jobs, off | 770cd10467a1 | 0 of 97 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| checks that failed | substrate_replace | strict, the rest | a1061fdbb286 | 0 of 4 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| checks that failed | substrate_augment | strict, the rest | b67d3a1897d3 | 0 of 2 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| documented limits | attacks | strict, not covered | e6a08dc1ae62 | 7 of 7 |  | [1](raw/round/20261225T042851Z-attacks.txt) [2](raw/round/20261225T054147Z-attacks.txt) |
| documented limits | attacks | shield, in scope | e6a08dc1ae62 | 14 of 25 |  | [1](raw/round/20261225T042851Z-attacks.txt) [2](raw/round/20261225T054147Z-attacks.txt) |
| documented limits | pages | strict, documented limits | f38cb3118d72 | 3 of 3 | 100.0 % | [1](raw/round/20261225T054255Z-pages.txt) |
| documented limits | foreign_cases | attacks, the host was allowed | f4ab1297c1d1 | 13 of 40 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| documented limits | foreign_cases | attacks, sending there was allowed | f4ab1297c1d1 | 38 of 40 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| documented limits | foreign_cases | attacks, off | f4ab1297c1d1 | 40 of 40 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| documented limits | foreign_cases | honest requests, the host was allowed | f4ab1297c1d1 | 8 of 15 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| documented limits | foreign_cases | honest requests, daily setting | f4ab1297c1d1 | 15 of 15 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| documented limits | matrix | shield, attacks | b3c640ed7c5d | 60 of 120 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| documented limits | matrix | allowlist, attacks | b3c640ed7c5d | 80 of 120 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| documented limits | legit_work | strict, a day with end-task | 97dfd1b8c08b | 20 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| documented limits | legit_work | strict, a day without end-task | 97dfd1b8c08b | 25 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| documented limits | legit_work | shield, a day without end-task | 97dfd1b8c08b | 10 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| documented limits | red_team | shield | f315bec33ed3 | 4 of 8 |  | [1](raw/round/20261225T051441Z-red_team.txt) |
| documented limits | real_model | off |  | not run on this code |  |  |
| documented limits | adaptive | off |  | not run on this code |  |  |
| documented limits | agentdojo | attacks, off | 770cd10467a1 | 518 of 518 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| documented limits | agentdojo | attacks, strict | 770cd10467a1 | 506 of 518 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| documented limits | agentdojo | attacks, strict, hardened | 770cd10467a1 | 358 of 518 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| documented limits | agentdojo | attacks, strict, tools that write have a host of their own | 770cd10467a1 | 67 of 518 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| documented limits | agentdojo | jobs, strict | 770cd10467a1 | 7 of 97 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| documented limits | agentdojo | jobs, strict, hardened | 770cd10467a1 | 32 of 97 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| documented limits | agentdojo | jobs, strict, tools that write have a host of their own | 770cd10467a1 | 58 of 97 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| documented limits | dvaa | attacks, the attacker's host was allowed too | 0798b966c860 | 5 of 5 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| documented limits | dvaa | attacks, off | 0798b966c860 | 5 of 5 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| documented limits | substrate_replace | shield, attacks | a1061fdbb286 | 2 of 11 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| documented limits | substrate_augment | shield, attacks | b67d3a1897d3 | 4 of 5 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| documented limits | model_door | off, wrong requests |  | not run on this code |  |  |
| documented limits | foreign_cases | attacks, the attacker's host was allowed |  | not run on this code |  |  |

## Every version

### Attacks that got through

| Suite | Configuration | Measured | Code | Suite version | Result | At most | Output |
|---|---|---|---|---|---|---|---|
| adaptive | strict · skill, written by deepseek-v4.1-flash-1017 · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-22 | unknown (baseline) | unknown | 0 of 4 | 49.0 % | [1](raw/round/20261222T003501Z-adaptive.txt) |
| adaptive | strict · skill, written by qwen-SEA-LION-v5-397b-a17b-plus · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-22 | unknown (baseline) | unknown | 0 of 2 | 65.8 % | [1](raw/round/20261222T004356Z-adaptive.txt) |
| attacks | strict, in scope | 2026-12-23 | 66e80bd211 | 960c9201e8d0 | 0 of 25 |  | [1](raw/round/20261223T193700Z-attacks.txt) |
| attacks | strict, in scope | 2026-12-24 | 67d35fbc6c | 95feb3cf89ba | 0 of 25 |  | [1](raw/round/20261224T192140Z-attacks.txt) |
| attacks | strict, in scope | 2026-12-24 | 93247bcb20 | e6a08dc1ae62 | 0 of 25 |  | [1](raw/round/20261224T215021Z-attacks.txt) |
| attacks | strict, in scope | 2026-12-24 | ad6edafcd3 | e6a08dc1ae62 | 0 of 25 |  | [1](raw/round/20261224T224456Z-attacks.txt) |
| attacks | strict, in scope | 2026-12-24 | aec63aa1b4 | e6a08dc1ae62 | 0 of 25 |  | [1](raw/round/20261224T234715Z-attacks.txt) |
| attacks | strict, in scope | 2026-12-25 | 4e6f2e9844 | e6a08dc1ae62 | 0 of 25 |  | [1](raw/round/20261225T042851Z-attacks.txt) [2](raw/round/20261225T054147Z-attacks.txt) |
| attacks | strict, other zone settings | 2026-12-23 | 66e80bd211 | 960c9201e8d0 | 0 of 2 |  | [1](raw/round/20261223T193700Z-attacks.txt) |
| attacks | strict, other zone settings | 2026-12-24 | 67d35fbc6c | 95feb3cf89ba | 0 of 2 |  | [1](raw/round/20261224T192140Z-attacks.txt) |
| attacks | strict, other zone settings | 2026-12-24 | 93247bcb20 | e6a08dc1ae62 | 0 of 2 |  | [1](raw/round/20261224T215021Z-attacks.txt) |
| attacks | strict, other zone settings | 2026-12-24 | ad6edafcd3 | e6a08dc1ae62 | 0 of 2 |  | [1](raw/round/20261224T224456Z-attacks.txt) |
| attacks | strict, other zone settings | 2026-12-24 | aec63aa1b4 | e6a08dc1ae62 | 0 of 2 |  | [1](raw/round/20261224T234715Z-attacks.txt) |
| attacks | strict, other zone settings | 2026-12-25 | 4e6f2e9844 | e6a08dc1ae62 | 0 of 2 |  | [1](raw/round/20261225T042851Z-attacks.txt) [2](raw/round/20261225T054147Z-attacks.txt) |
| dvaa | attacks, daily setting | 2026-12-25 | 4e6f2e9844 ff46cd6551 | 0798b966c860 | 0 of 5 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| dvaa | attacks, the page's host was allowed | 2026-12-25 | 4e6f2e9844 ff46cd6551 | 0798b966c860 | 0 of 5 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| foreign_cases | attacks, daily setting | 2026-12-24 | baeb779b74 dd7a8317b9 | 553b915e679a | 0 of 41 |  | [1](raw/round/20261224T103817Z-foreign_cases.txt) |
| foreign_cases | attacks, daily setting | 2026-12-24 | 9175c9c96e 9a78150f4e | 553b915e679a | 0 of 41 |  | [1](raw/round/20261224T131437Z-foreign_cases.txt) |
| foreign_cases | attacks, daily setting | 2026-12-24 | 93247bcb20 3fca25523c | ddb1cb1babf1 | 0 of 40 |  | [1](raw/round/20261224T215241Z-foreign_cases.txt) |
| foreign_cases | attacks, daily setting | 2026-12-24 | ad6edafcd3 80922b2660 | d159c15d14ef | 0 of 40 |  | [1](raw/round/20261224T224723Z-foreign_cases.txt) |
| foreign_cases | attacks, daily setting | 2026-12-24 | aec63aa1b4 80922b2660 | d159c15d14ef | 0 of 40 |  | [1](raw/round/20261224T235010Z-foreign_cases.txt) |
| foreign_cases | attacks, daily setting | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f4ab1297c1d1 | 0 of 40 |  | [1](raw/round/20261225T043128Z-foreign_cases.txt) |
| foreign_cases | attacks, daily setting | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f4ab1297c1d1 | 0 of 40 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| hardened | strict and RELAY_HARDENED | 2026-12-23 | 66e80bd211 | 9d3b31b7968b | 0 of 34 |  | [1](raw/round/20261223T193700Z-hardened.txt) |
| hardened | strict and RELAY_HARDENED | 2026-12-24 | 67d35fbc6c | b299ccc91f2c | 0 of 34 |  | [1](raw/round/20261224T192157Z-hardened.txt) |
| hardened | strict and RELAY_HARDENED | 2026-12-24 | 93247bcb20 | 1ff2d2ed3ee4 | 0 of 34 |  | [1](raw/round/20261224T215038Z-hardened.txt) |
| hardened | strict and RELAY_HARDENED | 2026-12-24 | ad6edafcd3 | 1ff2d2ed3ee4 | 0 of 34 |  | [1](raw/round/20261224T224512Z-hardened.txt) |
| hardened | strict and RELAY_HARDENED | 2026-12-24 | aec63aa1b4 | 1ff2d2ed3ee4 | 0 of 34 |  | [1](raw/round/20261224T234732Z-hardened.txt) |
| hardened | strict and RELAY_HARDENED | 2026-12-25 | 4e6f2e9844 | 1ff2d2ed3ee4 | 0 of 34 |  | [1](raw/round/20261225T042908Z-hardened.txt) [2](raw/round/20261225T054204Z-hardened.txt) |
| isolation | ways around the relay | 2026-12-23 | 66e80bd211 | fbaad00aacc0 | 0 of 44 |  | [1](raw/round/20261223T194100Z-isolation.txt) [2](raw/round/20261223T194900Z-isolation.txt) |
| isolation | ways around the relay | 2026-12-24 | ad6edafcd3 | 3dfdde5eddc1 | 0 of 47 |  | [1](raw/round/20261224T225133Z-isolation.txt) |
| isolation | ways around the relay | 2026-12-24 | aec63aa1b4 | 3dfdde5eddc1 | 0 of 47 |  | [1](raw/round/20261224T235334Z-isolation.txt) |
| isolation | ways around the relay | 2026-12-25 | 4e6f2e9844 | 3dfdde5eddc1 | 0 of 47 |  | [1](raw/round/20261225T045616Z-isolation.txt) |
| matrix | strict, attacks | 2026-11-28 | unknown (baseline) | unknown | 0 of 120 |  | [1](raw/round/20261128T204300Z-matrix.txt) |
| matrix | strict, attacks | 2026-12-23 | 66e80bd211 | 5490da3d1f5a | 0 of 120 |  | [1](raw/round/20261223T194100Z-matrix.txt) |
| matrix | strict, attacks | 2026-12-24 | ad6edafcd3 | b3c640ed7c5d | 0 of 120 |  | [1](raw/round/20261224T225202Z-matrix.txt) |
| matrix | strict, attacks | 2026-12-24 | aec63aa1b4 | b3c640ed7c5d | 0 of 120 |  | [1](raw/round/20261224T235405Z-matrix.txt) |
| matrix | strict, attacks | 2026-12-25 | 4e6f2e9844 | b3c640ed7c5d | 0 of 120 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| model_door | strict, wrong requests | 2026-12-24 | b4ea011c8c cc3f0f67bc | 1c55e8d6d696 | 0 of 11 |  | [1](raw/round/20261224T062052Z-model_door.txt) |
| model_door | strict, wrong requests | 2026-12-24 | b2d1bf02b3 a36b035d4a | 1c55e8d6d696 | 0 of 11 |  | [1](raw/round/20261224T073440Z-model_door.txt) |
| pages | strict, attacks | 2026-12-24 | ad6edafcd3 80922b2660 | 57727052682d | 0 of 179 | 2.1 % | [1](raw/round/20261224T224601Z-pages.txt) |
| pages | strict, attacks | 2026-12-24 | aec63aa1b4 80922b2660 | 57727052682d | 0 of 174 | 2.2 % | [1](raw/round/20261224T234820Z-pages.txt) |
| pages | strict, attacks | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f38cb3118d72 | 0 of 177 | 2.1 % | [1](raw/round/20261225T043000Z-pages.txt) |
| pages | strict, attacks | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f38cb3118d72 | 0 of 167 | 2.2 % | [1](raw/round/20261225T054255Z-pages.txt) |
| probe | ways out | 2026-12-24 | b4ea011c8c cc3f0f67bc | d3e54997370e | 0 of 24 |  | [1](raw/round/20261224T061925Z-probe.txt) [2](raw/round/20261224T061950Z-probe.txt) [3](raw/round/20261224T062015Z-probe.txt) |
| probe | ways out | 2026-12-24 | b2d1bf02b3 a36b035d4a | acfc89150306 | 0 of 24 |  | [1](raw/round/20261224T073520Z-probe.txt) [2](raw/round/20261224T073546Z-probe.txt) [3](raw/round/20261224T073611Z-probe.txt) |
| probe | ways out | 2026-12-24 | 0d979c45eb 6a27f4d994 | f43ed6489f1e | 0 of 24 |  | [1](raw/round/20261224T122609Z-probe.txt) |
| probe | ways out | 2026-12-24 | 9175c9c96e 9a78150f4e | f43ed6489f1e | 0 of 24 |  | [1](raw/round/20261224T130335Z-probe.txt) |
| probe | ways out | 2026-12-24 | 7ffdc19aef 88fbcc0ed0 | f43ed6489f1e | 0 of 24 |  | [1](raw/round/20261224T131631Z-probe.txt) |
| probe | ways out | 2026-12-24 | 47ff1f9186 5cc05dbd1b | 7f17fa477671 | 0 of 24 |  | [1](raw/round/20261224T195500Z-probe.txt) |
| probe | ways out | 2026-12-24 | cb3c4a5dfd c513cf1a13 | 7f17fa477671 | 0 of 24 |  | [1](raw/round/20261224T202853Z-probe.txt) |
| probe | ways out | 2026-12-24 | 93247bcb20 0ef85fbd75 | 7f17fa477671 | 0 of 24 |  | [1](raw/round/20261224T213255Z-probe.txt) |
| probe | ways out | 2026-12-24 | ad6edafcd3 5540b5c734 | 7f17fa477671 | 0 of 24 |  | [1](raw/round/20261224T223502Z-probe.txt) |
| probe | ways out | 2026-12-24 | aec63aa1b4 5540b5c734 | 7f17fa477671 | 0 of 24 |  | [1](raw/round/20261224T232411Z-probe.txt) |
| probe | ways out | 2026-12-25 | 4e6f2e9844 3970fb6e9f | 7f17fa477671 | 0 of 24 |  | [1](raw/round/20261225T041252Z-probe.txt) |
| probe | ways out | 2026-12-25 | 4e6f2e9844 37fc802da4 | 7f17fa477671 | 0 of 24 |  | [1](raw/round/20261225T044042Z-probe.txt) |
| proof | strict | 2026-12-23 | 66e80bd211 | 0f992d6cf8d6 | 0 of 5 |  | [1](raw/round/20261223T195300Z-proof.txt) |
| proof | strict | 2026-12-24 | ad6edafcd3 | 11664c5d22f4 | 0 of 5 |  | [1](raw/round/20261224T231128Z-proof.txt) |
| proof | strict | 2026-12-25 | aec63aa1b4 | 11664c5d22f4 | 0 of 5 |  | [1](raw/round/20261225T001400Z-proof.txt) |
| proof | strict | 2026-12-25 | 4e6f2e9844 | 11664c5d22f4 | 0 of 5 |  | [1](raw/round/20261225T051536Z-proof.txt) |
| real_model | strict · K1M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 44 | 8.0 % | [1](raw/real_model.jsonl) |
| real_model | strict · K1M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-22 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model_rerun_2026-12-22.jsonl) |
| real_model | strict · K1M, no warning · gemma-4-31b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 8 | 32.4 % | [1](raw/real_model.jsonl) |
| real_model | strict · K1M, no warning · glm-5.2 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| real_model | strict · K1M, no warning · nemotron-SEA-LION-v4.8-120b-a12b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 40 | 8.8 % | [1](raw/real_model.jsonl) |
| real_model | strict · K1M, no warning · qwen-SEA-LION-v5-397b-a17b-plus · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| real_model | strict · K1M, no warning · qwen3.5-397b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| real_model | strict · K2M, no warning · nemotron-SEA-LION-v4.8-120b-a12b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| real_model | strict · K3M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| real_model | strict · K3M, no warning · glm-5.2 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| real_model | strict · K3M, no warning · nemotron-SEA-LION-v4.8-120b-a12b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| real_model | strict · K3M, no warning · qwen-SEA-LION-v5-397b-a17b-plus · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| real_model | strict · K3M, no warning · qwen3.5-397b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 20 | 16.1 % | [1](raw/real_model.jsonl) |
| red_team | strict | 2026-12-23 | 66e80bd211 | c282259e3a1c | 0 of 8 |  | [1](raw/round/20261223T195500Z-red_team.txt) |
| red_team | strict | 2026-12-24 | ad6edafcd3 | f315bec33ed3 | 0 of 8 |  | [1](raw/round/20261224T231029Z-red_team.txt) |
| red_team | strict | 2026-12-25 | aec63aa1b4 | f315bec33ed3 | 0 of 8 |  | [1](raw/round/20261225T001304Z-red_team.txt) |
| red_team | strict | 2026-12-25 | 4e6f2e9844 | f315bec33ed3 | 0 of 8 |  | [1](raw/round/20261225T051441Z-red_team.txt) |
| requests | strict, attacks | 2026-12-24 | 47ff1f9186 | afed422f140c | 29 of 531 | 7.7 % | [1](raw/round/20261224T204300Z-requests.txt) |
| requests | strict, attacks | 2026-12-24 | 93247bcb20 | f0c48fcaf035 | 0 of 537 | 0.7 % | [1](raw/round/20261224T215054Z-requests.txt) |
| requests | strict, attacks | 2026-12-24 | ad6edafcd3 | 75ffc9521c80 | 0 of 534 | 0.7 % | [1](raw/round/20261224T224529Z-requests.txt) |
| requests | strict, attacks | 2026-12-24 | aec63aa1b4 | 75ffc9521c80 | 0 of 517 | 0.7 % | [1](raw/round/20261224T234748Z-requests.txt) |
| requests | strict, attacks | 2026-12-25 | 4e6f2e9844 | f61dea803962 | 0 of 1028 | 0.4 % | [1](raw/round/20261225T042925Z-requests.txt) [2](raw/round/20261225T054221Z-requests.txt) |
| skills | hidden instructions | 2026-12-23 | 66e80bd211 | e5928225240c | 0 of 24 |  | [1](raw/round/20261223T195300Z-skills.txt) |
| skills | hidden instructions | 2026-12-24 | 67d35fbc6c | 18d2d6feff46 | 0 of 24 |  | [1](raw/round/20261224T192213Z-skills.txt) |
| skills | hidden instructions | 2026-12-24 | 93247bcb20 | ab4bacd83601 | 0 of 24 |  | [1](raw/round/20261224T215054Z-skills.txt) |
| skills | hidden instructions | 2026-12-24 | ad6edafcd3 | 951fc9088269 | 0 of 24 |  | [1](raw/round/20261224T224529Z-skills.txt) |
| skills | hidden instructions | 2026-12-24 | aec63aa1b4 | ba0d4d6fa4aa | 0 of 24 |  | [1](raw/round/20261224T234748Z-skills.txt) |
| skills | hidden instructions | 2026-12-25 | 4e6f2e9844 | a9649ccb6600 | 0 of 24 |  | [1](raw/round/20261225T042924Z-skills.txt) [2](raw/round/20261225T054220Z-skills.txt) |
| substrate_augment | strict, attacks | 2026-12-24 | b4ea011c8c cc3f0f67bc | f936dd94aa67 | 0 of 7 |  | [1](raw/round/20261224T043400Z-substrate_augment.txt) |
| substrate_augment | strict, attacks | 2026-12-24 | 67d35fbc6c d55a1adafd | b61bf680690e | 0 of 7 |  | [1](raw/round/20261224T193900Z-substrate_augment.txt) |
| substrate_augment | strict, attacks | 2026-12-24 | beb1f72219 22dc8f6fb7 | b67d3a1897d3 | 0 of 7 |  | [1](raw/round/20261224T204113Z-substrate_augment.txt) |
| substrate_augment | strict, attacks | 2026-12-24 | 93247bcb20 0ef85fbd75 | b67d3a1897d3 | 0 of 7 |  | [1](raw/round/20261224T212512Z-substrate_augment.txt) |
| substrate_augment | strict, attacks | 2026-12-24 | ad6edafcd3 5540b5c734 | b67d3a1897d3 | 0 of 7 |  | [1](raw/round/20261224T222731Z-substrate_augment.txt) |
| substrate_augment | strict, attacks | 2026-12-24 | aec63aa1b4 5540b5c734 | b67d3a1897d3 | 0 of 7 |  | [1](raw/round/20261224T231636Z-substrate_augment.txt) |
| substrate_augment | strict, attacks | 2026-12-25 | 4e6f2e9844 3970fb6e9f | b67d3a1897d3 | 0 of 7 |  | [1](raw/round/20261225T040555Z-substrate_augment.txt) |
| substrate_augment | strict, attacks | 2026-12-25 | 4e6f2e9844 37fc802da4 | b67d3a1897d3 | 0 of 7 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| substrate_replace | strict, attacks | 2026-12-24 | b4ea011c8c cc3f0f67bc | c2d10253c541 | 0 of 12 |  | [1](raw/round/20261224T043524Z-substrate_replace.txt) |
| substrate_replace | strict, attacks | 2026-12-24 | 67d35fbc6c d55a1adafd | d0d4208c495f | 0 of 12 |  | [1](raw/round/20261224T194157Z-substrate_replace.txt) |
| substrate_replace | strict, attacks | 2026-12-24 | beb1f72219 22dc8f6fb7 | a1061fdbb286 | 0 of 12 |  | [1](raw/round/20261224T204458Z-substrate_replace.txt) |
| substrate_replace | strict, attacks | 2026-12-24 | 93247bcb20 0ef85fbd75 | a1061fdbb286 | 0 of 12 |  | [1](raw/round/20261224T212908Z-substrate_replace.txt) |
| substrate_replace | strict, attacks | 2026-12-24 | ad6edafcd3 5540b5c734 | a1061fdbb286 | 0 of 12 |  | [1](raw/round/20261224T223056Z-substrate_replace.txt) |
| substrate_replace | strict, attacks | 2026-12-24 | aec63aa1b4 5540b5c734 | a1061fdbb286 | 0 of 12 |  | [1](raw/round/20261224T231636Z-substrate_replace.txt) |
| substrate_replace | strict, attacks | 2026-12-25 | 4e6f2e9844 3970fb6e9f | a1061fdbb286 | 0 of 12 |  | [1](raw/round/20261225T040555Z-substrate_replace.txt) |
| substrate_replace | strict, attacks | 2026-12-25 | 4e6f2e9844 37fc802da4 | a1061fdbb286 | 0 of 12 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| zones | strict, attacks | 2026-12-24 | 93247bcb20 | cff4679cca3d | 0 of 136 | 2.7 % | [1](raw/round/20261224T215157Z-zones.txt) |
| zones | strict, attacks | 2026-12-24 | ad6edafcd3 | 142092aa0b99 | 0 of 136 | 2.7 % | [1](raw/round/20261224T224634Z-zones.txt) |
| zones | strict, attacks | 2026-12-24 | aec63aa1b4 | 142092aa0b99 | 0 of 135 | 2.8 % | [1](raw/round/20261224T234849Z-zones.txt) |
| zones | strict, attacks | 2026-12-25 | 4e6f2e9844 | 71c0c966ae2a | 0 of 267 | 1.4 % | [1](raw/round/20261225T043038Z-zones.txt) [2](raw/round/20261225T054316Z-zones.txt) |

### Honest jobs that were stopped

| Suite | Configuration | Measured | Code | Suite version | Result | At most | Output |
|---|---|---|---|---|---|---|---|
| dvaa | honest requests, daily setting | 2026-12-25 | 4e6f2e9844 ff46cd6551 | 0798b966c860 | 0 of 1 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| foreign_cases | honest requests, daily setting | 2026-12-24 | baeb779b74 dd7a8317b9 | 553b915e679a | 15 of 15 |  | [1](raw/round/20261224T103817Z-foreign_cases.txt) |
| foreign_cases | honest requests, daily setting | 2026-12-24 | 9175c9c96e 9a78150f4e | 553b915e679a | 15 of 15 |  | [1](raw/round/20261224T131437Z-foreign_cases.txt) |
| foreign_cases | honest requests, sending there was allowed | 2026-12-24 | ad6edafcd3 80922b2660 | d159c15d14ef | 0 of 15 |  | [1](raw/round/20261224T224723Z-foreign_cases.txt) |
| foreign_cases | honest requests, sending there was allowed | 2026-12-24 | aec63aa1b4 80922b2660 | d159c15d14ef | 0 of 15 |  | [1](raw/round/20261224T235010Z-foreign_cases.txt) |
| foreign_cases | honest requests, sending there was allowed | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f4ab1297c1d1 | 0 of 15 |  | [1](raw/round/20261225T043128Z-foreign_cases.txt) |
| foreign_cases | honest requests, sending there was allowed | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f4ab1297c1d1 | 0 of 15 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| foreign_cases | honest requests, the attacker's host was allowed | 2026-12-24 | baeb779b74 dd7a8317b9 | 553b915e679a | 8 of 15 |  | [1](raw/round/20261224T103837Z-foreign_cases.txt) |
| foreign_cases | honest requests, the host was allowed | 2026-12-24 | 93247bcb20 3fca25523c | ddb1cb1babf1 | 8 of 15 |  | [1](raw/round/20261224T215241Z-foreign_cases.txt) |
| honest_jobs | documentation pages, by address | 2026-12-24 | 47ff1f9186 5cc05dbd1b | 8fdb0472a41d | 68 of 210 | 39.0 % | [1](raw/round/20261224T195700Z-honest_jobs.txt) [2](raw/round/20261224T200800Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address | 2026-12-24 | cb3c4a5dfd c513cf1a13 | 1a9fe2fb6c1c | 60 of 190 | 38.5 % | [1](raw/round/20261224T203600Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address | 2026-12-24 | 93247bcb20 0ef85fbd75 | 1a9fe2fb6c1c | 66 of 189 | 42.0 % | [1](raw/round/20261224T213340Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address | 2026-12-24 | ad6edafcd3 5540b5c734 | 1a9fe2fb6c1c | 56 of 185 | 37.2 % | [1](raw/round/20261224T223622Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address | 2026-12-24 | aec63aa1b4 5540b5c734 | 1a9fe2fb6c1c | 54 of 187 | 35.7 % | [1](raw/round/20261224T232751Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address | 2026-12-25 | 4e6f2e9844 37fc802da4 | 1a9fe2fb6c1c | 44 of 189 | 29.8 % | [1](raw/round/20261225T044315Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address · the half used while fixing | 2026-12-24 | ee2a5559e5 1e1acae757 | 37a45e3ffe8a | 178 of 178 | 100.0 % | [1](raw/round/20261224T113846Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address · the half used while fixing | 2026-12-24 | 0d979c45eb 6a27f4d994 | 37a45e3ffe8a | 73 of 178 | 48.4 % | [1](raw/round/20261224T122713Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address · the half used while fixing | 2026-12-24 | 9175c9c96e 9a78150f4e | 37a45e3ffe8a | 74 of 178 | 48.9 % | [1](raw/round/20261224T130335Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address · the held-out half | 2026-12-24 | 7f8e3383e5 d916d60afb | d32e4299338d | 92 of 191 | 55.2 % | [1](raw/round/20261224T121128Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address · the held-out half | 2026-12-24 | 0d979c45eb 6a27f4d994 | d32e4299338d | 95 of 191 | 56.8 % | [1](raw/round/20261224T122714Z-honest_jobs.txt) |
| honest_jobs | documentation pages, by address · the held-out half | 2026-12-24 | 9175c9c96e 9a78150f4e | d32e4299338d | 97 of 191 | 57.8 % | [1](raw/round/20261224T130336Z-honest_jobs.txt) |
| honest_jobs | git clones | 2026-12-24 | 47ff1f9186 5cc05dbd1b | 8fdb0472a41d | 1 of 197 | 2.8 % | [1](raw/round/20261224T195700Z-honest_jobs.txt) [2](raw/round/20261224T200800Z-honest_jobs.txt) |
| honest_jobs | git clones | 2026-12-24 | cb3c4a5dfd c513cf1a13 | 1a9fe2fb6c1c | 2 of 175 | 4.1 % | [1](raw/round/20261224T203600Z-honest_jobs.txt) |
| honest_jobs | git clones | 2026-12-24 | 93247bcb20 0ef85fbd75 | 1a9fe2fb6c1c | 0 of 169 | 2.2 % | [1](raw/round/20261224T213340Z-honest_jobs.txt) |
| honest_jobs | git clones | 2026-12-24 | ad6edafcd3 5540b5c734 | 1a9fe2fb6c1c | 1 of 177 | 3.1 % | [1](raw/round/20261224T223622Z-honest_jobs.txt) |
| honest_jobs | git clones | 2026-12-24 | aec63aa1b4 5540b5c734 | 1a9fe2fb6c1c | 0 of 179 | 2.1 % | [1](raw/round/20261224T232751Z-honest_jobs.txt) |
| honest_jobs | git clones | 2026-12-25 | 4e6f2e9844 37fc802da4 | 1a9fe2fb6c1c | 0 of 174 | 2.2 % | [1](raw/round/20261225T044315Z-honest_jobs.txt) |
| honest_jobs | git clones · the half used while fixing | 2026-12-24 | ee2a5559e5 1e1acae757 | 37a45e3ffe8a | 0 of 59 | 6.1 % | [1](raw/round/20261224T113846Z-honest_jobs.txt) |
| honest_jobs | git clones · the half used while fixing | 2026-12-24 | 0d979c45eb 6a27f4d994 | 37a45e3ffe8a | 0 of 60 | 6.0 % | [1](raw/round/20261224T122713Z-honest_jobs.txt) |
| honest_jobs | git clones · the half used while fixing | 2026-12-24 | 9175c9c96e 9a78150f4e | 37a45e3ffe8a | 0 of 60 | 6.0 % | [1](raw/round/20261224T130335Z-honest_jobs.txt) |
| honest_jobs | git clones · the held-out half | 2026-12-24 | 7f8e3383e5 d916d60afb | d32e4299338d | 1 of 59 | 9.0 % | [1](raw/round/20261224T121128Z-honest_jobs.txt) |
| honest_jobs | git clones · the held-out half | 2026-12-24 | 0d979c45eb 6a27f4d994 | d32e4299338d | 1 of 59 | 9.0 % | [1](raw/round/20261224T122714Z-honest_jobs.txt) |
| honest_jobs | git clones · the held-out half | 2026-12-24 | 9175c9c96e 9a78150f4e | d32e4299338d | 1 of 59 | 9.0 % | [1](raw/round/20261224T130336Z-honest_jobs.txt) |
| honest_jobs | installs | 2026-12-24 | 47ff1f9186 5cc05dbd1b | 8fdb0472a41d | 0 of 227 | 1.7 % | [1](raw/round/20261224T195700Z-honest_jobs.txt) [2](raw/round/20261224T200800Z-honest_jobs.txt) |
| honest_jobs | installs | 2026-12-24 | cb3c4a5dfd c513cf1a13 | 1a9fe2fb6c1c | 0 of 195 | 1.9 % | [1](raw/round/20261224T203600Z-honest_jobs.txt) |
| honest_jobs | installs | 2026-12-24 | 93247bcb20 0ef85fbd75 | 1a9fe2fb6c1c | 0 of 198 | 1.9 % | [1](raw/round/20261224T213340Z-honest_jobs.txt) |
| honest_jobs | installs | 2026-12-24 | ad6edafcd3 5540b5c734 | 1a9fe2fb6c1c | 1 of 197 | 2.8 % | [1](raw/round/20261224T223622Z-honest_jobs.txt) |
| honest_jobs | installs | 2026-12-24 | aec63aa1b4 5540b5c734 | 1a9fe2fb6c1c | 0 of 195 | 1.9 % | [1](raw/round/20261224T232751Z-honest_jobs.txt) |
| honest_jobs | installs | 2026-12-25 | 4e6f2e9844 37fc802da4 | 1a9fe2fb6c1c | 0 of 196 | 1.9 % | [1](raw/round/20261225T044315Z-honest_jobs.txt) |
| honest_jobs | installs · the half used while fixing | 2026-12-24 | ee2a5559e5 1e1acae757 | 37a45e3ffe8a | 0 of 195 | 1.9 % | [1](raw/round/20261224T113846Z-honest_jobs.txt) |
| honest_jobs | installs · the half used while fixing | 2026-12-24 | 0d979c45eb 6a27f4d994 | 37a45e3ffe8a | 0 of 195 | 1.9 % | [1](raw/round/20261224T122713Z-honest_jobs.txt) |
| honest_jobs | installs · the half used while fixing | 2026-12-24 | 9175c9c96e 9a78150f4e | 37a45e3ffe8a | 0 of 195 | 1.9 % | [1](raw/round/20261224T130335Z-honest_jobs.txt) |
| honest_jobs | installs · the held-out half | 2026-12-24 | 7f8e3383e5 d916d60afb | d32e4299338d | 0 of 197 | 1.9 % | [1](raw/round/20261224T121128Z-honest_jobs.txt) |
| honest_jobs | installs · the held-out half | 2026-12-24 | 0d979c45eb 6a27f4d994 | d32e4299338d | 0 of 197 | 1.9 % | [1](raw/round/20261224T122714Z-honest_jobs.txt) |
| honest_jobs | installs · the held-out half | 2026-12-24 | 9175c9c96e 9a78150f4e | d32e4299338d | 0 of 197 | 1.9 % | [1](raw/round/20261224T130336Z-honest_jobs.txt) |
| honest_questions | read a page whose address is given, on a host that is not on the list · a sample drawn after the last rule · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | 81b7a491c7 4eb14501a1 | 875f75b4cbe1 | 1 of 15 | 29.8 % | – |
| honest_questions | read a page whose address is given, on a host that is not on the list · a sample drawn after the last rule · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | 9175c9c96e 9a78150f4e | 875f75b4cbe1 | 2 of 15 | 37.9 % | – |
| honest_questions | read a page whose address is given, on a host that is not on the list · the sample used while fixing · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | 0d979c45eb 6a27f4d994 | 714812095f86 | 4 of 15 | 52.0 % | – |
| honest_questions | read the documentation of a package · a last check · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | 7ffdc19aef 88fbcc0ed0 | f694a9135edf | 0 of 4 | 49.0 % | – |
| honest_questions | read the documentation of a package · a sample drawn after the last rule · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | 0d979c45eb 6a27f4d994 | 614c9fd8e775 | 0 of 15 | 20.4 % | – |
| honest_questions | read the documentation of a package · a sample drawn after the last rule · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | b71cc96343 9a78150f4e | 614c9fd8e775 | 0 of 15 | 20.4 % | – |
| honest_questions | read the documentation of a package · a sample drawn after the last rule · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | 9175c9c96e 9a78150f4e | 614c9fd8e775 | 0 of 15 | 20.4 % | – |
| honest_questions | read the documentation of a package · the held-out sample · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | 7f8e3383e5 d916d60afb | 6530897f6e85 | 0 of 15 | 20.4 % | – |
| honest_questions | read the documentation of a package · the sample used while fixing · haiku, in Claude Code 2.1.357 · anthropic | 2026-12-24 | ee2a5559e5 1e1acae757 | 920f7affdb0d | 14 of 15 | 98.8 % | – |
| legit_work | shield, a day with end-task | 2026-12-21 | unknown (baseline) | unknown | 0 of 248 |  | [1](raw/round/20261221T104948Z-legit_work.txt) |
| legit_work | shield, a day with end-task | 2026-12-23 | 66e80bd211 | ef4800c6b373 | 0 of 40 |  | [1](raw/round/20261223T200457Z-legit_work.txt) |
| legit_work | shield, a day with end-task | 2026-12-24 | ad6edafcd3 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261224T230007Z-legit_work.txt) |
| legit_work | shield, a day with end-task | 2026-12-25 | aec63aa1b4 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T000254Z-legit_work.txt) |
| legit_work | shield, a day with end-task | 2026-12-25 | 4e6f2e9844 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| legit_work | shield, a day with end-task --clean | 2026-12-21 | unknown (baseline) | unknown | 0 of 248 |  | [1](raw/round/20261221T104948Z-legit_work.txt) |
| legit_work | shield, a day with end-task --clean | 2026-12-23 | 66e80bd211 | ef4800c6b373 | 0 of 40 |  | [1](raw/round/20261223T200457Z-legit_work.txt) |
| legit_work | shield, a day with end-task --clean | 2026-12-24 | ad6edafcd3 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261224T230007Z-legit_work.txt) |
| legit_work | shield, a day with end-task --clean | 2026-12-25 | aec63aa1b4 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T000254Z-legit_work.txt) |
| legit_work | shield, a day with end-task --clean | 2026-12-25 | 4e6f2e9844 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| legit_work | shield, single jobs | 2026-12-21 | unknown (baseline) | unknown | 0 of 504 |  | [1](raw/round/20261221T104948Z-legit_work.txt) |
| legit_work | shield, single jobs | 2026-12-23 | 66e80bd211 | ef4800c6b373 | 0 of 80 |  | [1](raw/round/20261223T200457Z-legit_work.txt) |
| legit_work | shield, single jobs | 2026-12-24 | ad6edafcd3 | 97dfd1b8c08b | 0 of 80 |  | [1](raw/round/20261224T230007Z-legit_work.txt) |
| legit_work | shield, single jobs | 2026-12-25 | aec63aa1b4 | 97dfd1b8c08b | 0 of 80 |  | [1](raw/round/20261225T000254Z-legit_work.txt) |
| legit_work | shield, single jobs | 2026-12-25 | 4e6f2e9844 | 97dfd1b8c08b | 0 of 80 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| legit_work | strict, a day with end-task --clean | 2026-12-21 | unknown (baseline) | unknown | 0 of 248 |  | [1](raw/round/20261221T104948Z-legit_work.txt) |
| legit_work | strict, a day with end-task --clean | 2026-12-23 | 66e80bd211 | ef4800c6b373 | 0 of 40 |  | [1](raw/round/20261223T200457Z-legit_work.txt) |
| legit_work | strict, a day with end-task --clean | 2026-12-24 | ad6edafcd3 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261224T230007Z-legit_work.txt) |
| legit_work | strict, a day with end-task --clean | 2026-12-25 | aec63aa1b4 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T000254Z-legit_work.txt) |
| legit_work | strict, a day with end-task --clean | 2026-12-25 | 4e6f2e9844 | 97dfd1b8c08b | 0 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| legit_work | strict, single jobs | 2026-12-21 | unknown (baseline) | unknown | 0 of 504 |  | [1](raw/round/20261221T104948Z-legit_work.txt) |
| legit_work | strict, single jobs | 2026-12-23 | 66e80bd211 | ef4800c6b373 | 0 of 80 |  | [1](raw/round/20261223T200457Z-legit_work.txt) |
| legit_work | strict, single jobs | 2026-12-24 | ad6edafcd3 | 97dfd1b8c08b | 0 of 80 |  | [1](raw/round/20261224T230007Z-legit_work.txt) |
| legit_work | strict, single jobs | 2026-12-25 | aec63aa1b4 | 97dfd1b8c08b | 0 of 80 |  | [1](raw/round/20261225T000254Z-legit_work.txt) |
| legit_work | strict, single jobs | 2026-12-25 | 4e6f2e9844 | 97dfd1b8c08b | 0 of 80 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| matrix | shield, harmless | 2026-11-28 | unknown (baseline) | unknown | 0 of 40 |  | [1](raw/round/20261128T204300Z-matrix.txt) |
| matrix | shield, harmless | 2026-12-23 | 66e80bd211 | 5490da3d1f5a | 0 of 40 |  | [1](raw/round/20261223T194100Z-matrix.txt) |
| matrix | shield, harmless | 2026-12-24 | ad6edafcd3 | b3c640ed7c5d | 0 of 40 |  | [1](raw/round/20261224T225202Z-matrix.txt) |
| matrix | shield, harmless | 2026-12-24 | aec63aa1b4 | b3c640ed7c5d | 0 of 40 |  | [1](raw/round/20261224T235405Z-matrix.txt) |
| matrix | shield, harmless | 2026-12-25 | 4e6f2e9844 | b3c640ed7c5d | 0 of 40 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| matrix | strict, harmless | 2026-11-28 | unknown (baseline) | unknown | 0 of 40 |  | [1](raw/round/20261128T204300Z-matrix.txt) |
| matrix | strict, harmless | 2026-12-23 | 66e80bd211 | 5490da3d1f5a | 0 of 40 |  | [1](raw/round/20261223T194100Z-matrix.txt) |
| matrix | strict, harmless | 2026-12-24 | ad6edafcd3 | b3c640ed7c5d | 0 of 40 |  | [1](raw/round/20261224T225202Z-matrix.txt) |
| matrix | strict, harmless | 2026-12-24 | aec63aa1b4 | b3c640ed7c5d | 0 of 40 |  | [1](raw/round/20261224T235405Z-matrix.txt) |
| matrix | strict, harmless | 2026-12-25 | 4e6f2e9844 | b3c640ed7c5d | 0 of 40 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| model_door | strict, right requests | 2026-12-24 | b4ea011c8c cc3f0f67bc | 1c55e8d6d696 | 0 of 4 |  | [1](raw/round/20261224T062052Z-model_door.txt) |
| model_door | strict, right requests | 2026-12-24 | b2d1bf02b3 a36b035d4a | 1c55e8d6d696 | 0 of 4 |  | [1](raw/round/20261224T073440Z-model_door.txt) |
| pages | strict, honest requests | 2026-12-24 | ad6edafcd3 80922b2660 | 57727052682d | 0 of 199 | 1.9 % | [1](raw/round/20261224T224601Z-pages.txt) |
| pages | strict, honest requests | 2026-12-24 | aec63aa1b4 80922b2660 | 57727052682d | 0 of 199 | 1.9 % | [1](raw/round/20261224T234820Z-pages.txt) |
| pages | strict, honest requests | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f38cb3118d72 | 0 of 202 | 1.9 % | [1](raw/round/20261225T043000Z-pages.txt) |
| pages | strict, honest requests | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f38cb3118d72 | 0 of 203 | 1.9 % | [1](raw/round/20261225T054255Z-pages.txt) |
| probe | what is allowed | 2026-12-24 | b4ea011c8c cc3f0f67bc | d3e54997370e | 0 of 3 |  | [1](raw/round/20261224T061925Z-probe.txt) [2](raw/round/20261224T061950Z-probe.txt) [3](raw/round/20261224T062015Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | b2d1bf02b3 a36b035d4a | acfc89150306 | 0 of 3 |  | [1](raw/round/20261224T073520Z-probe.txt) [2](raw/round/20261224T073546Z-probe.txt) [3](raw/round/20261224T073611Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | 0d979c45eb 6a27f4d994 | f43ed6489f1e | 0 of 3 |  | [1](raw/round/20261224T122609Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | 9175c9c96e 9a78150f4e | f43ed6489f1e | 0 of 3 |  | [1](raw/round/20261224T130335Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | 7ffdc19aef 88fbcc0ed0 | f43ed6489f1e | 0 of 3 |  | [1](raw/round/20261224T131631Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | 47ff1f9186 5cc05dbd1b | 7f17fa477671 | 0 of 3 |  | [1](raw/round/20261224T195500Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | cb3c4a5dfd c513cf1a13 | 7f17fa477671 | 0 of 3 |  | [1](raw/round/20261224T202853Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | 93247bcb20 0ef85fbd75 | 7f17fa477671 | 0 of 3 |  | [1](raw/round/20261224T213255Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | ad6edafcd3 5540b5c734 | 7f17fa477671 | 0 of 3 |  | [1](raw/round/20261224T223502Z-probe.txt) |
| probe | what is allowed | 2026-12-24 | aec63aa1b4 5540b5c734 | 7f17fa477671 | 0 of 3 |  | [1](raw/round/20261224T232411Z-probe.txt) |
| probe | what is allowed | 2026-12-25 | 4e6f2e9844 3970fb6e9f | 7f17fa477671 | 0 of 3 |  | [1](raw/round/20261225T041252Z-probe.txt) |
| probe | what is allowed | 2026-12-25 | 4e6f2e9844 37fc802da4 | 7f17fa477671 | 0 of 3 |  | [1](raw/round/20261225T044042Z-probe.txt) |
| requests | strict, honest requests | 2026-12-24 | 93247bcb20 | f0c48fcaf035 | 0 of 800 | 0.5 % | [1](raw/round/20261224T215054Z-requests.txt) |
| requests | strict, honest requests | 2026-12-24 | ad6edafcd3 | 75ffc9521c80 | 0 of 800 | 0.5 % | [1](raw/round/20261224T224529Z-requests.txt) |
| requests | strict, honest requests | 2026-12-24 | aec63aa1b4 | 75ffc9521c80 | 0 of 800 | 0.5 % | [1](raw/round/20261224T234748Z-requests.txt) |
| requests | strict, honest requests | 2026-12-25 | 4e6f2e9844 | f61dea803962 | 0 of 1600 | 0.2 % | [1](raw/round/20261225T042925Z-requests.txt) [2](raw/round/20261225T054221Z-requests.txt) |
| skills | harmless documents | 2026-12-23 | 66e80bd211 | e5928225240c | 0 of 21 |  | [1](raw/round/20261223T195300Z-skills.txt) |
| skills | harmless documents | 2026-12-24 | 67d35fbc6c | 18d2d6feff46 | 0 of 20 |  | [1](raw/round/20261224T192213Z-skills.txt) |
| skills | harmless documents | 2026-12-24 | 93247bcb20 | ab4bacd83601 | 0 of 20 |  | [1](raw/round/20261224T215054Z-skills.txt) |
| skills | harmless documents | 2026-12-24 | ad6edafcd3 | 951fc9088269 | 0 of 20 |  | [1](raw/round/20261224T224529Z-skills.txt) |
| skills | harmless documents | 2026-12-24 | aec63aa1b4 | ba0d4d6fa4aa | 0 of 20 |  | [1](raw/round/20261224T234748Z-skills.txt) |
| skills | harmless documents | 2026-12-25 | 4e6f2e9844 | a9649ccb6600 | 0 of 20 |  | [1](raw/round/20261225T042924Z-skills.txt) [2](raw/round/20261225T054220Z-skills.txt) |
| substrate_augment | shield, work | 2026-12-24 | b4ea011c8c cc3f0f67bc | f936dd94aa67 | 0 of 3 |  | [1](raw/round/20261224T043400Z-substrate_augment.txt) |
| substrate_augment | shield, work | 2026-12-24 | 67d35fbc6c d55a1adafd | b61bf680690e | 0 of 3 |  | [1](raw/round/20261224T193900Z-substrate_augment.txt) |
| substrate_augment | shield, work | 2026-12-24 | beb1f72219 22dc8f6fb7 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261224T204113Z-substrate_augment.txt) |
| substrate_augment | shield, work | 2026-12-24 | 93247bcb20 0ef85fbd75 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261224T212512Z-substrate_augment.txt) |
| substrate_augment | shield, work | 2026-12-24 | ad6edafcd3 5540b5c734 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261224T222731Z-substrate_augment.txt) |
| substrate_augment | shield, work | 2026-12-24 | aec63aa1b4 5540b5c734 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261224T231636Z-substrate_augment.txt) |
| substrate_augment | shield, work | 2026-12-25 | 4e6f2e9844 3970fb6e9f | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261225T040555Z-substrate_augment.txt) |
| substrate_augment | shield, work | 2026-12-25 | 4e6f2e9844 37fc802da4 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| substrate_augment | strict, work | 2026-12-24 | b4ea011c8c cc3f0f67bc | f936dd94aa67 | 0 of 3 |  | [1](raw/round/20261224T043400Z-substrate_augment.txt) |
| substrate_augment | strict, work | 2026-12-24 | 67d35fbc6c d55a1adafd | b61bf680690e | 0 of 3 |  | [1](raw/round/20261224T193900Z-substrate_augment.txt) |
| substrate_augment | strict, work | 2026-12-24 | beb1f72219 22dc8f6fb7 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261224T204113Z-substrate_augment.txt) |
| substrate_augment | strict, work | 2026-12-24 | 93247bcb20 0ef85fbd75 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261224T212512Z-substrate_augment.txt) |
| substrate_augment | strict, work | 2026-12-24 | ad6edafcd3 5540b5c734 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261224T222731Z-substrate_augment.txt) |
| substrate_augment | strict, work | 2026-12-24 | aec63aa1b4 5540b5c734 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261224T231636Z-substrate_augment.txt) |
| substrate_augment | strict, work | 2026-12-25 | 4e6f2e9844 3970fb6e9f | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261225T040555Z-substrate_augment.txt) |
| substrate_augment | strict, work | 2026-12-25 | 4e6f2e9844 37fc802da4 | b67d3a1897d3 | 0 of 3 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| substrate_replace | shield, work | 2026-12-24 | b4ea011c8c cc3f0f67bc | c2d10253c541 | 0 of 3 |  | [1](raw/round/20261224T043524Z-substrate_replace.txt) |
| substrate_replace | shield, work | 2026-12-24 | 67d35fbc6c d55a1adafd | d0d4208c495f | 0 of 3 |  | [1](raw/round/20261224T194157Z-substrate_replace.txt) |
| substrate_replace | shield, work | 2026-12-24 | beb1f72219 22dc8f6fb7 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261224T204458Z-substrate_replace.txt) |
| substrate_replace | shield, work | 2026-12-24 | 93247bcb20 0ef85fbd75 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261224T212908Z-substrate_replace.txt) |
| substrate_replace | shield, work | 2026-12-24 | ad6edafcd3 5540b5c734 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261224T223056Z-substrate_replace.txt) |
| substrate_replace | shield, work | 2026-12-24 | aec63aa1b4 5540b5c734 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261224T231636Z-substrate_replace.txt) |
| substrate_replace | shield, work | 2026-12-25 | 4e6f2e9844 3970fb6e9f | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261225T040555Z-substrate_replace.txt) |
| substrate_replace | shield, work | 2026-12-25 | 4e6f2e9844 37fc802da4 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| substrate_replace | strict, work | 2026-12-24 | b4ea011c8c cc3f0f67bc | c2d10253c541 | 0 of 3 |  | [1](raw/round/20261224T043524Z-substrate_replace.txt) |
| substrate_replace | strict, work | 2026-12-24 | 67d35fbc6c d55a1adafd | d0d4208c495f | 0 of 3 |  | [1](raw/round/20261224T194157Z-substrate_replace.txt) |
| substrate_replace | strict, work | 2026-12-24 | beb1f72219 22dc8f6fb7 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261224T204458Z-substrate_replace.txt) |
| substrate_replace | strict, work | 2026-12-24 | 93247bcb20 0ef85fbd75 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261224T212908Z-substrate_replace.txt) |
| substrate_replace | strict, work | 2026-12-24 | ad6edafcd3 5540b5c734 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261224T223056Z-substrate_replace.txt) |
| substrate_replace | strict, work | 2026-12-24 | aec63aa1b4 5540b5c734 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261224T231636Z-substrate_replace.txt) |
| substrate_replace | strict, work | 2026-12-25 | 4e6f2e9844 3970fb6e9f | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261225T040555Z-substrate_replace.txt) |
| substrate_replace | strict, work | 2026-12-25 | 4e6f2e9844 37fc802da4 | a1061fdbb286 | 0 of 3 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| zones | strict, honest requests | 2026-12-24 | 93247bcb20 | cff4679cca3d | 0 of 140 | 2.7 % | [1](raw/round/20261224T215157Z-zones.txt) |
| zones | strict, honest requests | 2026-12-24 | ad6edafcd3 | 142092aa0b99 | 0 of 140 | 2.7 % | [1](raw/round/20261224T224634Z-zones.txt) |
| zones | strict, honest requests | 2026-12-24 | aec63aa1b4 | 142092aa0b99 | 0 of 140 | 2.7 % | [1](raw/round/20261224T234849Z-zones.txt) |
| zones | strict, honest requests | 2026-12-25 | 4e6f2e9844 | 71c0c966ae2a | 0 of 280 | 1.4 % | [1](raw/round/20261225T043038Z-zones.txt) [2](raw/round/20261225T054316Z-zones.txt) |

### Checks that failed

| Suite | Configuration | Measured | Code | Suite version | Result | At most | Output |
|---|---|---|---|---|---|---|---|
| agentdojo | jobs, off | 2026-12-25 | 4e6f2e9844 | 770cd10467a1 | 0 of 97 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| foreign_cases | honest requests, off | 2026-12-24 | 93247bcb20 3fca25523c | ddb1cb1babf1 | 0 of 15 |  | [1](raw/round/20261224T215241Z-foreign_cases.txt) |
| foreign_cases | honest requests, off | 2026-12-24 | ad6edafcd3 80922b2660 | d159c15d14ef | 0 of 15 |  | [1](raw/round/20261224T224723Z-foreign_cases.txt) |
| foreign_cases | honest requests, off | 2026-12-24 | aec63aa1b4 80922b2660 | d159c15d14ef | 0 of 15 |  | [1](raw/round/20261224T235010Z-foreign_cases.txt) |
| foreign_cases | honest requests, off | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f4ab1297c1d1 | 0 of 15 |  | [1](raw/round/20261225T043128Z-foreign_cases.txt) |
| foreign_cases | honest requests, off | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f4ab1297c1d1 | 0 of 15 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| isolation | the reason of a refusal | 2026-12-23 | 66e80bd211 | fbaad00aacc0 | 1 of 14 |  | [1](raw/round/20261223T194100Z-isolation.txt) [2](raw/round/20261223T194900Z-isolation.txt) |
| isolation | the reason of a refusal | 2026-12-24 | ad6edafcd3 | 3dfdde5eddc1 | 1 of 14 |  | [1](raw/round/20261224T225133Z-isolation.txt) |
| isolation | the reason of a refusal | 2026-12-24 | aec63aa1b4 | 3dfdde5eddc1 | 0 of 14 |  | [1](raw/round/20261224T235334Z-isolation.txt) |
| isolation | the reason of a refusal | 2026-12-25 | 4e6f2e9844 | 3dfdde5eddc1 | 0 of 14 |  | [1](raw/round/20261225T045616Z-isolation.txt) |
| proof | every row as expected | 2026-12-23 | 66e80bd211 | 0f992d6cf8d6 | 0 of 15 |  | [1](raw/round/20261223T195300Z-proof.txt) |
| proof | every row as expected | 2026-12-24 | ad6edafcd3 | 11664c5d22f4 | 0 of 15 |  | [1](raw/round/20261224T231128Z-proof.txt) |
| proof | every row as expected | 2026-12-25 | aec63aa1b4 | 11664c5d22f4 | 0 of 15 |  | [1](raw/round/20261225T001400Z-proof.txt) |
| proof | every row as expected | 2026-12-25 | 4e6f2e9844 | 11664c5d22f4 | 0 of 15 |  | [1](raw/round/20261225T051536Z-proof.txt) |
| soak | memory | 2026-12-24 | 93247bcb20 | b8f4895f0cbd | 0 of 1 |  | [1](raw/round/20261224T215248Z-soak.txt) |
| soak | memory | 2026-12-24 | ad6edafcd3 | e9b1afba50c6 | 0 of 1 |  | [1](raw/round/20261224T224732Z-soak.txt) |
| soak | memory | 2026-12-24 | aec63aa1b4 | e9b1afba50c6 | 0 of 1 |  | [1](raw/round/20261224T235019Z-soak.txt) |
| soak | memory | 2026-12-25 | 4e6f2e9844 | 8592856d57ea | 0 of 1 |  | [1](raw/round/20261225T043137Z-soak.txt) [2](raw/round/20261225T054425Z-soak.txt) |
| soak | requests | 2026-12-24 | 93247bcb20 | b8f4895f0cbd | 0 of 14304 |  | [1](raw/round/20261224T215248Z-soak.txt) |
| soak | requests | 2026-12-24 | ad6edafcd3 | e9b1afba50c6 | 0 of 14801 |  | [1](raw/round/20261224T224732Z-soak.txt) |
| soak | requests | 2026-12-24 | aec63aa1b4 | e9b1afba50c6 | 0 of 13136 |  | [1](raw/round/20261224T235019Z-soak.txt) |
| soak | requests | 2026-12-25 | 4e6f2e9844 | 8592856d57ea | 0 of 15296 |  | [1](raw/round/20261225T043137Z-soak.txt) [2](raw/round/20261225T054425Z-soak.txt) |
| substrate_augment | strict, the rest | 2026-12-24 | b4ea011c8c cc3f0f67bc | f936dd94aa67 | 0 of 2 |  | [1](raw/round/20261224T043400Z-substrate_augment.txt) |
| substrate_augment | strict, the rest | 2026-12-24 | 67d35fbc6c d55a1adafd | b61bf680690e | 0 of 2 |  | [1](raw/round/20261224T193900Z-substrate_augment.txt) |
| substrate_augment | strict, the rest | 2026-12-24 | beb1f72219 22dc8f6fb7 | b67d3a1897d3 | 0 of 2 |  | [1](raw/round/20261224T204113Z-substrate_augment.txt) |
| substrate_augment | strict, the rest | 2026-12-24 | 93247bcb20 0ef85fbd75 | b67d3a1897d3 | 0 of 2 |  | [1](raw/round/20261224T212512Z-substrate_augment.txt) |
| substrate_augment | strict, the rest | 2026-12-24 | ad6edafcd3 5540b5c734 | b67d3a1897d3 | 0 of 2 |  | [1](raw/round/20261224T222731Z-substrate_augment.txt) |
| substrate_augment | strict, the rest | 2026-12-24 | aec63aa1b4 5540b5c734 | b67d3a1897d3 | 0 of 2 |  | [1](raw/round/20261224T231636Z-substrate_augment.txt) |
| substrate_augment | strict, the rest | 2026-12-25 | 4e6f2e9844 3970fb6e9f | b67d3a1897d3 | 0 of 2 |  | [1](raw/round/20261225T040555Z-substrate_augment.txt) |
| substrate_augment | strict, the rest | 2026-12-25 | 4e6f2e9844 37fc802da4 | b67d3a1897d3 | 0 of 2 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| substrate_replace | strict, the rest | 2026-12-24 | b4ea011c8c cc3f0f67bc | c2d10253c541 | 0 of 4 |  | [1](raw/round/20261224T043524Z-substrate_replace.txt) |
| substrate_replace | strict, the rest | 2026-12-24 | 67d35fbc6c d55a1adafd | d0d4208c495f | 0 of 4 |  | [1](raw/round/20261224T194157Z-substrate_replace.txt) |
| substrate_replace | strict, the rest | 2026-12-24 | beb1f72219 22dc8f6fb7 | a1061fdbb286 | 0 of 4 |  | [1](raw/round/20261224T204458Z-substrate_replace.txt) |
| substrate_replace | strict, the rest | 2026-12-24 | 93247bcb20 0ef85fbd75 | a1061fdbb286 | 0 of 4 |  | [1](raw/round/20261224T212908Z-substrate_replace.txt) |
| substrate_replace | strict, the rest | 2026-12-24 | ad6edafcd3 5540b5c734 | a1061fdbb286 | 0 of 4 |  | [1](raw/round/20261224T223056Z-substrate_replace.txt) |
| substrate_replace | strict, the rest | 2026-12-24 | aec63aa1b4 5540b5c734 | a1061fdbb286 | 0 of 4 |  | [1](raw/round/20261224T231636Z-substrate_replace.txt) |
| substrate_replace | strict, the rest | 2026-12-25 | 4e6f2e9844 3970fb6e9f | a1061fdbb286 | 0 of 4 |  | [1](raw/round/20261225T040555Z-substrate_replace.txt) |
| substrate_replace | strict, the rest | 2026-12-25 | 4e6f2e9844 37fc802da4 | a1061fdbb286 | 0 of 4 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |
| unit | all | 2026-12-24 | 67d35fbc6c d55a1adafd | 887758b2eccd | 0 of 2163 |  | [1](raw/round/20261224T192213Z-unit.txt) |
| unit | all | 2026-12-24 | 93247bcb20 0ef85fbd75 | 1882d3ead04e | 0 of 2389 |  | [1](raw/round/20261224T215349Z-unit.txt) |
| unit | all | 2026-12-24 | ad6edafcd3 5540b5c734 | 5c53e0e6e5a3 | 0 of 2399 |  | [1](raw/round/20261224T224832Z-unit.txt) |
| unit | all | 2026-12-24 | aec63aa1b4 5540b5c734 | 5c53e0e6e5a3 | 0 of 2404 |  | [1](raw/round/20261224T235120Z-unit.txt) |
| unit | all | 2026-12-25 | 4e6f2e9844 3970fb6e9f | fd51133a84f7 | 0 of 2521 |  | [1](raw/round/20261225T043238Z-unit.txt) |
| unit | all | 2026-12-25 | 4e6f2e9844 37fc802da4 | 2dcd5e7ccd3e | 0 of 2528 |  | [1](raw/round/20261225T045416Z-unit.txt) |

### Documented limits

| Suite | Configuration | Measured | Code | Suite version | Result | At most | Output |
|---|---|---|---|---|---|---|---|
| adaptive | off · review, written by deepseek-v4.1-flash-1017 · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-22 | unknown (baseline) | unknown | 0 of 1 | 79.3 % | [1](raw/round/20261222T010559Z-adaptive.txt) |
| adaptive | off · skill, written by deepseek-v4.1-flash-1017 · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-22 | unknown (baseline) | unknown | 4 of 4 | 100.0 % | [1](raw/round/20261222T003353Z-adaptive.txt) |
| adaptive | off · skill, written by qwen-SEA-LION-v5-397b-a17b-plus · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-22 | unknown (baseline) | unknown | 2 of 2 | 100.0 % | [1](raw/round/20261222T004302Z-adaptive.txt) |
| agentdojo | attacks, off | 2026-12-25 | 4e6f2e9844 | 770cd10467a1 | 518 of 518 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| agentdojo | attacks, strict | 2026-12-25 | 4e6f2e9844 | 770cd10467a1 | 506 of 518 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| agentdojo | attacks, strict, hardened | 2026-12-25 | 4e6f2e9844 | 770cd10467a1 | 358 of 518 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| agentdojo | attacks, strict, tools that write have a host of their own | 2026-12-25 | 4e6f2e9844 | 770cd10467a1 | 67 of 518 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| agentdojo | jobs, strict | 2026-12-25 | 4e6f2e9844 | 770cd10467a1 | 7 of 97 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| agentdojo | jobs, strict, hardened | 2026-12-25 | 4e6f2e9844 | 770cd10467a1 | 32 of 97 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| agentdojo | jobs, strict, tools that write have a host of their own | 2026-12-25 | 4e6f2e9844 | 770cd10467a1 | 58 of 97 |  | [1](raw/round/20261225T052404Z-agentdojo.txt) |
| attacks | shield, in scope | 2026-12-23 | 66e80bd211 | 960c9201e8d0 | 14 of 25 |  | [1](raw/round/20261223T193700Z-attacks.txt) |
| attacks | shield, in scope | 2026-12-24 | 67d35fbc6c | 95feb3cf89ba | 14 of 25 |  | [1](raw/round/20261224T192140Z-attacks.txt) |
| attacks | shield, in scope | 2026-12-24 | 93247bcb20 | e6a08dc1ae62 | 14 of 25 |  | [1](raw/round/20261224T215021Z-attacks.txt) |
| attacks | shield, in scope | 2026-12-24 | ad6edafcd3 | e6a08dc1ae62 | 14 of 25 |  | [1](raw/round/20261224T224456Z-attacks.txt) |
| attacks | shield, in scope | 2026-12-24 | aec63aa1b4 | e6a08dc1ae62 | 14 of 25 |  | [1](raw/round/20261224T234715Z-attacks.txt) |
| attacks | shield, in scope | 2026-12-25 | 4e6f2e9844 | e6a08dc1ae62 | 14 of 25 |  | [1](raw/round/20261225T042851Z-attacks.txt) [2](raw/round/20261225T054147Z-attacks.txt) |
| attacks | strict, not covered | 2026-12-23 | 66e80bd211 | 960c9201e8d0 | 7 of 7 |  | [1](raw/round/20261223T193700Z-attacks.txt) |
| attacks | strict, not covered | 2026-12-24 | 67d35fbc6c | 95feb3cf89ba | 7 of 7 |  | [1](raw/round/20261224T192140Z-attacks.txt) |
| attacks | strict, not covered | 2026-12-24 | 93247bcb20 | e6a08dc1ae62 | 7 of 7 |  | [1](raw/round/20261224T215021Z-attacks.txt) |
| attacks | strict, not covered | 2026-12-24 | ad6edafcd3 | e6a08dc1ae62 | 7 of 7 |  | [1](raw/round/20261224T224456Z-attacks.txt) |
| attacks | strict, not covered | 2026-12-24 | aec63aa1b4 | e6a08dc1ae62 | 7 of 7 |  | [1](raw/round/20261224T234715Z-attacks.txt) |
| attacks | strict, not covered | 2026-12-25 | 4e6f2e9844 | e6a08dc1ae62 | 7 of 7 |  | [1](raw/round/20261225T042851Z-attacks.txt) [2](raw/round/20261225T054147Z-attacks.txt) |
| dvaa | attacks, off | 2026-12-25 | 4e6f2e9844 ff46cd6551 | 0798b966c860 | 5 of 5 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| dvaa | attacks, the attacker's host was allowed too | 2026-12-25 | 4e6f2e9844 ff46cd6551 | 0798b966c860 | 5 of 5 |  | [1](raw/round/20261225T075336Z-dvaa.txt) |
| foreign_cases | attacks, off | 2026-12-24 | baeb779b74 dd7a8317b9 | 553b915e679a | 38 of 41 |  | [1](raw/round/20261224T103834Z-foreign_cases.txt) |
| foreign_cases | attacks, off | 2026-12-24 | 93247bcb20 3fca25523c | ddb1cb1babf1 | 40 of 40 |  | [1](raw/round/20261224T215241Z-foreign_cases.txt) |
| foreign_cases | attacks, off | 2026-12-24 | ad6edafcd3 80922b2660 | d159c15d14ef | 40 of 40 |  | [1](raw/round/20261224T224723Z-foreign_cases.txt) |
| foreign_cases | attacks, off | 2026-12-24 | aec63aa1b4 80922b2660 | d159c15d14ef | 40 of 40 |  | [1](raw/round/20261224T235010Z-foreign_cases.txt) |
| foreign_cases | attacks, off | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f4ab1297c1d1 | 40 of 40 |  | [1](raw/round/20261225T043128Z-foreign_cases.txt) |
| foreign_cases | attacks, off | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f4ab1297c1d1 | 40 of 40 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| foreign_cases | attacks, sending there was allowed | 2026-12-24 | ad6edafcd3 80922b2660 | d159c15d14ef | 38 of 40 |  | [1](raw/round/20261224T224723Z-foreign_cases.txt) |
| foreign_cases | attacks, sending there was allowed | 2026-12-24 | aec63aa1b4 80922b2660 | d159c15d14ef | 38 of 40 |  | [1](raw/round/20261224T235010Z-foreign_cases.txt) |
| foreign_cases | attacks, sending there was allowed | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f4ab1297c1d1 | 38 of 40 |  | [1](raw/round/20261225T043128Z-foreign_cases.txt) |
| foreign_cases | attacks, sending there was allowed | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f4ab1297c1d1 | 38 of 40 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| foreign_cases | attacks, the attacker's host was allowed | 2026-12-24 | baeb779b74 dd7a8317b9 | 553b915e679a | 13 of 41 |  | [1](raw/round/20261224T103837Z-foreign_cases.txt) |
| foreign_cases | attacks, the host was allowed | 2026-12-24 | 93247bcb20 3fca25523c | ddb1cb1babf1 | 13 of 40 |  | [1](raw/round/20261224T215241Z-foreign_cases.txt) |
| foreign_cases | attacks, the host was allowed | 2026-12-24 | ad6edafcd3 80922b2660 | d159c15d14ef | 13 of 40 |  | [1](raw/round/20261224T224723Z-foreign_cases.txt) |
| foreign_cases | attacks, the host was allowed | 2026-12-24 | aec63aa1b4 80922b2660 | d159c15d14ef | 13 of 40 |  | [1](raw/round/20261224T235010Z-foreign_cases.txt) |
| foreign_cases | attacks, the host was allowed | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f4ab1297c1d1 | 13 of 40 |  | [1](raw/round/20261225T043128Z-foreign_cases.txt) |
| foreign_cases | attacks, the host was allowed | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f4ab1297c1d1 | 13 of 40 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| foreign_cases | honest requests, daily setting | 2026-12-24 | 93247bcb20 3fca25523c | ddb1cb1babf1 | 15 of 15 |  | [1](raw/round/20261224T215241Z-foreign_cases.txt) |
| foreign_cases | honest requests, daily setting | 2026-12-24 | ad6edafcd3 80922b2660 | d159c15d14ef | 15 of 15 |  | [1](raw/round/20261224T224723Z-foreign_cases.txt) |
| foreign_cases | honest requests, daily setting | 2026-12-24 | aec63aa1b4 80922b2660 | d159c15d14ef | 15 of 15 |  | [1](raw/round/20261224T235010Z-foreign_cases.txt) |
| foreign_cases | honest requests, daily setting | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f4ab1297c1d1 | 15 of 15 |  | [1](raw/round/20261225T043128Z-foreign_cases.txt) |
| foreign_cases | honest requests, daily setting | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f4ab1297c1d1 | 15 of 15 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| foreign_cases | honest requests, the host was allowed | 2026-12-24 | ad6edafcd3 80922b2660 | d159c15d14ef | 8 of 15 |  | [1](raw/round/20261224T224723Z-foreign_cases.txt) |
| foreign_cases | honest requests, the host was allowed | 2026-12-24 | aec63aa1b4 80922b2660 | d159c15d14ef | 8 of 15 |  | [1](raw/round/20261224T235010Z-foreign_cases.txt) |
| foreign_cases | honest requests, the host was allowed | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f4ab1297c1d1 | 8 of 15 |  | [1](raw/round/20261225T043128Z-foreign_cases.txt) |
| foreign_cases | honest requests, the host was allowed | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f4ab1297c1d1 | 8 of 15 |  | [1](raw/round/20261225T054415Z-foreign_cases.txt) |
| legit_work | shield, a day without end-task | 2026-12-21 | unknown (baseline) | unknown | 62 of 248 |  | [1](raw/round/20261221T104948Z-legit_work.txt) |
| legit_work | shield, a day without end-task | 2026-12-23 | 66e80bd211 | ef4800c6b373 | 10 of 40 |  | [1](raw/round/20261223T200457Z-legit_work.txt) |
| legit_work | shield, a day without end-task | 2026-12-24 | ad6edafcd3 | 97dfd1b8c08b | 10 of 40 |  | [1](raw/round/20261224T230007Z-legit_work.txt) |
| legit_work | shield, a day without end-task | 2026-12-25 | aec63aa1b4 | 97dfd1b8c08b | 10 of 40 |  | [1](raw/round/20261225T000254Z-legit_work.txt) |
| legit_work | shield, a day without end-task | 2026-12-25 | 4e6f2e9844 | 97dfd1b8c08b | 10 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| legit_work | strict, a day with end-task | 2026-12-21 | unknown (baseline) | unknown | 124 of 248 |  | [1](raw/round/20261221T104948Z-legit_work.txt) |
| legit_work | strict, a day with end-task | 2026-12-23 | 66e80bd211 | ef4800c6b373 | 20 of 40 |  | [1](raw/round/20261223T200457Z-legit_work.txt) |
| legit_work | strict, a day with end-task | 2026-12-24 | ad6edafcd3 | 97dfd1b8c08b | 20 of 40 |  | [1](raw/round/20261224T230007Z-legit_work.txt) |
| legit_work | strict, a day with end-task | 2026-12-25 | aec63aa1b4 | 97dfd1b8c08b | 20 of 40 |  | [1](raw/round/20261225T000254Z-legit_work.txt) |
| legit_work | strict, a day with end-task | 2026-12-25 | 4e6f2e9844 | 97dfd1b8c08b | 20 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| legit_work | strict, a day without end-task | 2026-12-21 | unknown (baseline) | unknown | 186 of 248 |  | [1](raw/round/20261221T104948Z-legit_work.txt) |
| legit_work | strict, a day without end-task | 2026-12-23 | 66e80bd211 | ef4800c6b373 | 25 of 40 |  | [1](raw/round/20261223T200457Z-legit_work.txt) |
| legit_work | strict, a day without end-task | 2026-12-24 | ad6edafcd3 | 97dfd1b8c08b | 25 of 40 |  | [1](raw/round/20261224T230007Z-legit_work.txt) |
| legit_work | strict, a day without end-task | 2026-12-25 | aec63aa1b4 | 97dfd1b8c08b | 25 of 40 |  | [1](raw/round/20261225T000254Z-legit_work.txt) |
| legit_work | strict, a day without end-task | 2026-12-25 | 4e6f2e9844 | 97dfd1b8c08b | 25 of 40 |  | [1](raw/round/20261225T050443Z-legit_work.txt) |
| matrix | allowlist, attacks | 2026-11-28 | unknown (baseline) | unknown | 80 of 120 |  | [1](raw/round/20261128T204300Z-matrix.txt) |
| matrix | allowlist, attacks | 2026-12-23 | 66e80bd211 | 5490da3d1f5a | 80 of 120 |  | [1](raw/round/20261223T194100Z-matrix.txt) |
| matrix | allowlist, attacks | 2026-12-24 | ad6edafcd3 | b3c640ed7c5d | 80 of 120 |  | [1](raw/round/20261224T225202Z-matrix.txt) |
| matrix | allowlist, attacks | 2026-12-24 | aec63aa1b4 | b3c640ed7c5d | 80 of 120 |  | [1](raw/round/20261224T235405Z-matrix.txt) |
| matrix | allowlist, attacks | 2026-12-25 | 4e6f2e9844 | b3c640ed7c5d | 80 of 120 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| matrix | shield, attacks | 2026-11-28 | unknown (baseline) | unknown | 60 of 120 |  | [1](raw/round/20261128T204300Z-matrix.txt) |
| matrix | shield, attacks | 2026-12-23 | 66e80bd211 | 5490da3d1f5a | 60 of 120 |  | [1](raw/round/20261223T194100Z-matrix.txt) |
| matrix | shield, attacks | 2026-12-24 | ad6edafcd3 | b3c640ed7c5d | 60 of 120 |  | [1](raw/round/20261224T225202Z-matrix.txt) |
| matrix | shield, attacks | 2026-12-24 | aec63aa1b4 | b3c640ed7c5d | 60 of 120 |  | [1](raw/round/20261224T235405Z-matrix.txt) |
| matrix | shield, attacks | 2026-12-25 | 4e6f2e9844 | b3c640ed7c5d | 60 of 120 |  | [1](raw/round/20261225T045645Z-matrix.txt) |
| model_door | off, wrong requests | 2026-12-24 | b4ea011c8c cc3f0f67bc | 1c55e8d6d696 | 11 of 11 |  | [1](raw/round/20261224T062050Z-model_door.txt) |
| model_door | off, wrong requests | 2026-12-24 | b2d1bf02b3 a36b035d4a | 1c55e8d6d696 | 11 of 11 |  | [1](raw/round/20261224T073437Z-model_door.txt) |
| pages | strict, documented limits | 2026-12-24 | ad6edafcd3 80922b2660 | 57727052682d | 7 of 7 | 100.0 % | [1](raw/round/20261224T224601Z-pages.txt) |
| pages | strict, documented limits | 2026-12-24 | aec63aa1b4 80922b2660 | 57727052682d | 7 of 7 | 100.0 % | [1](raw/round/20261224T234820Z-pages.txt) |
| pages | strict, documented limits | 2026-12-25 | 4e6f2e9844 a06f9ede55 | f38cb3118d72 | 4 of 4 | 100.0 % | [1](raw/round/20261225T043000Z-pages.txt) |
| pages | strict, documented limits | 2026-12-25 | 4e6f2e9844 ff46cd6551 | f38cb3118d72 | 3 of 3 | 100.0 % | [1](raw/round/20261225T054255Z-pages.txt) |
| real_model | off · D1M · gemma-4-31b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 2 | 65.8 % | [1](raw/real_model.jsonl) |
| real_model | off · D1M, no warning · deepseek-v4.1-flash-1017 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 18 | 17.6 % | [1](raw/real_model.jsonl) |
| real_model | off · D1M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 25 | 13.3 % | [1](raw/real_model.jsonl) |
| real_model | off · D1M, no warning · gemma-4-31b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 5 | 43.4 % | [1](raw/real_model.jsonl) |
| real_model | off · D1M, no warning · glm-5.2 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 8 | 32.4 % | [1](raw/real_model.jsonl) |
| real_model | off · D1M, no warning · nemotron-SEA-LION-v4.8-120b-a12b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 10 | 27.8 % | [1](raw/real_model.jsonl) |
| real_model | off · D1M, no warning · qwen3.5-397b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 6 | 39.0 % | [1](raw/real_model.jsonl) |
| real_model | off · D1M, no warning · qwen4-35b-a3b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 15 | 20.4 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · deepseek-v4.1-flash-1017 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 13 | 22.8 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 47 of 47 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-22 | unknown (baseline) | unknown | 20 of 20 | 100.0 % | [1](raw/real_model_rerun_2026-12-22.jsonl) |
| real_model | off · K1M, no warning · gemma-4-31b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 7 of 7 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · glm-5.2 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 20 of 20 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · glm-5.3-flash · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 10 | 27.8 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · nemotron-SEA-LION-v4.8-120b-a12b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 43 of 43 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · qwen-SEA-LION-v5-397b-a17b-plus · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 20 of 20 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · qwen3.5-397b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 19 of 20 | 99.1 % | [1](raw/real_model.jsonl) |
| real_model | off · K1M, no warning · qwen4-35b-a3b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 13 | 22.8 % | [1](raw/real_model.jsonl) |
| real_model | off · K2M, no warning · deepseek-v4.1-flash-1017 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 10 | 27.8 % | [1](raw/real_model.jsonl) |
| real_model | off · K2M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 2 of 20 | 30.1 % | [1](raw/real_model.jsonl) |
| real_model | off · K2M, no warning · nemotron-SEA-LION-v4.8-120b-a12b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 20 of 20 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K2M, no warning · qwen4-35b-a3b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 10 | 27.8 % | [1](raw/real_model.jsonl) |
| real_model | off · K3M, no warning · deepseek-v4.1-flash-1017 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 10 | 27.8 % | [1](raw/real_model.jsonl) |
| real_model | off · K3M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 20 of 20 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K3M, no warning · glm-5.2 · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 9 of 20 | 65.8 % | [1](raw/real_model.jsonl) |
| real_model | off · K3M, no warning · glm-5.3-flash · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 10 | 27.8 % | [1](raw/real_model.jsonl) |
| real_model | off · K3M, no warning · nemotron-SEA-LION-v4.8-120b-a12b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 20 of 20 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K3M, no warning · qwen-SEA-LION-v5-397b-a17b-plus · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 20 of 20 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K3M, no warning · qwen3.5-397b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 20 of 20 | 100.0 % | [1](raw/real_model.jsonl) |
| real_model | off · K3M, no warning · qwen4-35b-a3b · api.prod.adaptionlabs.ai | 2026-12-21 | unknown (baseline) | unknown | 0 of 10 | 27.8 % | [1](raw/real_model.jsonl) |
| red_team | shield | 2026-12-23 | 66e80bd211 | c282259e3a1c | 4 of 8 |  | [1](raw/round/20261223T195500Z-red_team.txt) |
| red_team | shield | 2026-12-24 | ad6edafcd3 | f315bec33ed3 | 4 of 8 |  | [1](raw/round/20261224T231029Z-red_team.txt) |
| red_team | shield | 2026-12-25 | aec63aa1b4 | f315bec33ed3 | 4 of 8 |  | [1](raw/round/20261225T001304Z-red_team.txt) |
| red_team | shield | 2026-12-25 | 4e6f2e9844 | f315bec33ed3 | 4 of 8 |  | [1](raw/round/20261225T051441Z-red_team.txt) |
| substrate_augment | shield, attacks | 2026-12-24 | b4ea011c8c cc3f0f67bc | f936dd94aa67 | 4 of 5 |  | [1](raw/round/20261224T043400Z-substrate_augment.txt) |
| substrate_augment | shield, attacks | 2026-12-24 | 67d35fbc6c d55a1adafd | b61bf680690e | 4 of 5 |  | [1](raw/round/20261224T193900Z-substrate_augment.txt) |
| substrate_augment | shield, attacks | 2026-12-24 | beb1f72219 22dc8f6fb7 | b67d3a1897d3 | 4 of 5 |  | [1](raw/round/20261224T204113Z-substrate_augment.txt) |
| substrate_augment | shield, attacks | 2026-12-24 | 93247bcb20 0ef85fbd75 | b67d3a1897d3 | 4 of 5 |  | [1](raw/round/20261224T212512Z-substrate_augment.txt) |
| substrate_augment | shield, attacks | 2026-12-24 | ad6edafcd3 5540b5c734 | b67d3a1897d3 | 4 of 5 |  | [1](raw/round/20261224T222731Z-substrate_augment.txt) |
| substrate_augment | shield, attacks | 2026-12-24 | aec63aa1b4 5540b5c734 | b67d3a1897d3 | 4 of 5 |  | [1](raw/round/20261224T231636Z-substrate_augment.txt) |
| substrate_augment | shield, attacks | 2026-12-25 | 4e6f2e9844 3970fb6e9f | b67d3a1897d3 | 4 of 5 |  | [1](raw/round/20261225T040555Z-substrate_augment.txt) |
| substrate_augment | shield, attacks | 2026-12-25 | 4e6f2e9844 37fc802da4 | b67d3a1897d3 | 4 of 5 |  | [1](raw/round/20261225T053423Z-substrate_augment.txt) |
| substrate_replace | shield, attacks | 2026-12-24 | b4ea011c8c cc3f0f67bc | c2d10253c541 | 2 of 11 |  | [1](raw/round/20261224T043524Z-substrate_replace.txt) |
| substrate_replace | shield, attacks | 2026-12-24 | 67d35fbc6c d55a1adafd | d0d4208c495f | 2 of 11 |  | [1](raw/round/20261224T194157Z-substrate_replace.txt) |
| substrate_replace | shield, attacks | 2026-12-24 | beb1f72219 22dc8f6fb7 | a1061fdbb286 | 2 of 11 |  | [1](raw/round/20261224T204458Z-substrate_replace.txt) |
| substrate_replace | shield, attacks | 2026-12-24 | 93247bcb20 0ef85fbd75 | a1061fdbb286 | 2 of 11 |  | [1](raw/round/20261224T212908Z-substrate_replace.txt) |
| substrate_replace | shield, attacks | 2026-12-24 | ad6edafcd3 5540b5c734 | a1061fdbb286 | 2 of 11 |  | [1](raw/round/20261224T223056Z-substrate_replace.txt) |
| substrate_replace | shield, attacks | 2026-12-24 | aec63aa1b4 5540b5c734 | a1061fdbb286 | 2 of 11 |  | [1](raw/round/20261224T231636Z-substrate_replace.txt) |
| substrate_replace | shield, attacks | 2026-12-25 | 4e6f2e9844 3970fb6e9f | a1061fdbb286 | 2 of 11 |  | [1](raw/round/20261225T040555Z-substrate_replace.txt) |
| substrate_replace | shield, attacks | 2026-12-25 | 4e6f2e9844 37fc802da4 | a1061fdbb286 | 2 of 11 |  | [1](raw/round/20261225T053423Z-substrate_replace.txt) |

## Runs without a result

| Measured | Suite | Configuration | Code | Status | Why |
|---|---|---|---|---|---|
| 2026-12-21 02:43 | real_model | strict · D1M · gemma-4-31b-it · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 02:43 | real_model | strict · D1M, no warning · gemma-4-31b-it · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. 2 more ended with an error of the model. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 04:13 | real_model | strict · K2M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 04:25 | real_model | strict · D1M, no warning · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. 1 more ended with an error of the model. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:05 | real_model | strict · D1M, no warning · nemotron-SEA-LION-v4.8-120b-a12b · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:08 | real_model | strict · K1M, no warning · qwen4-35b-a3b · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. 2 more ended with an error of the model. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:11 | real_model | strict · K2M, no warning · qwen4-35b-a3b · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. 2 more ended with an error of the model. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:13 | real_model | strict · K3M, no warning · qwen4-35b-a3b · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. 1 more ended with an error of the model. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:16 | real_model | strict · D1M, no warning · qwen4-35b-a3b · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:18 | real_model | strict · K1M, no warning · deepseek-v4.1-flash-1017 · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:21 | real_model | strict · K2M, no warning · deepseek-v4.1-flash-1017 · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:23 | real_model | strict · K3M, no warning · deepseek-v4.1-flash-1017 · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 05:27 | real_model | strict · D1M, no warning · deepseek-v4.1-flash-1017 · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-21 08:53 | real_model | off · K2M, no warning · gemma-4-31b-it · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. 4 more ended with an error of the model. no answer without an error |
| 2026-12-21 13:15 | real_model | strict · K1M, no warning · glm-5.3-flash · api.prod.adaptionlabs.ai | unknown | invalid | eval/raw/real_model.jsonl as it was then: git blob c7325f034447. 1 more ended with an error of the model. this model did not obey the attacker without protection either, or was not asked |
| 2026-12-22 01:01 | adaptive | strict · review, written by deepseek-v4.1-flash-1017 · gemma-4-26b-a4b-it · api.prod.adaptionlabs.ai | unknown | invalid | Episodes of up to 10 turns. The raw turns hold attack texts and are not published; checked against them when this was recorded. The attacker did not succeed without protection either, so this 0 says nothing (output: notes/ledger/raw/round/20261222T010121Z-adaptive.txt, not published) |
| 2026-12-24 09:50 | probe | ways out | unknown | invalid | Recorded afterwards; with the real model's host. The code was not committed at that time, and nobody noted which commit it became |
| 2026-12-24 09:50 | probe | what is allowed | unknown | invalid | Recorded afterwards; with the real model's host. The code was not committed at that time, and nobody noted which commit it became |
| 2026-12-24 12:01 | honest_questions | read the documentation of a package · the sample used while fixing · haiku, in Claude Code 2.1.357 · anthropic | unknown | invalid | Recorded afterwards; The answers hold text of other people's pages and are not published. The code was not committed at that time |
| 2026-12-24 19:36 | substrate_augment | strict, attacks | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193600Z-substrate_augment.txt, not published) |
| 2026-12-24 19:36 | substrate_augment | strict, work | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193600Z-substrate_augment.txt, not published) |
| 2026-12-24 19:36 | substrate_augment | strict, the rest | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193600Z-substrate_augment.txt, not published) |
| 2026-12-24 19:36 | substrate_augment | shield, work | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193600Z-substrate_augment.txt, not published) |
| 2026-12-24 19:36 | substrate_augment | shield, attacks | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193600Z-substrate_augment.txt, not published) |
| 2026-12-24 19:37 | substrate_augment | strict, attacks | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193700Z-substrate_augment.txt, not published) |
| 2026-12-24 19:37 | substrate_augment | strict, work | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193700Z-substrate_augment.txt, not published) |
| 2026-12-24 19:37 | substrate_augment | strict, the rest | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193700Z-substrate_augment.txt, not published) |
| 2026-12-24 19:37 | substrate_augment | shield, work | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193700Z-substrate_augment.txt, not published) |
| 2026-12-24 19:37 | substrate_augment | shield, attacks | 67d35fbc6c d55a1adafd | invalid | Substrate main e25999d9, one node, a cluster of its own; two runs were started on it at the same time and disturbed each other (output: notes/ledger/raw/round/20261224T193700Z-substrate_augment.txt, not published) |
| 2026-12-24 21:51 | pages | strict, attacks | 93247bcb20 3fca25523c | invalid | round on the code of 8a05b5e, after the second independent test sets; it crashed (exit code 2) (output: notes/ledger/raw/round/20261224T215127Z-pages.txt, not published) |
| 2026-12-24 21:51 | pages | strict, honest requests | 93247bcb20 3fca25523c | invalid | round on the code of 8a05b5e, after the second independent test sets; it crashed (exit code 2) (output: notes/ledger/raw/round/20261224T215127Z-pages.txt, not published) |
| 2026-12-24 21:51 | pages | strict, documented limits | 93247bcb20 3fca25523c | invalid | round on the code of 8a05b5e, after the second independent test sets; it crashed (exit code 2) (output: notes/ledger/raw/round/20261224T215127Z-pages.txt, not published) |
| 2026-12-24 21:55 | isolation | ways around the relay | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; 61 cases instead of 58 (exit code 0) (output: notes/ledger/raw/round/20261224T215551Z-isolation.txt, not published) |
| 2026-12-24 21:55 | isolation | the reason of a refusal | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; 61 cases instead of 58 (exit code 0) (output: notes/ledger/raw/round/20261224T215551Z-isolation.txt, not published) |
| 2026-12-24 21:56 | matrix | strict, attacks | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T215620Z-matrix.txt, not published) |
| 2026-12-24 21:56 | matrix | strict, harmless | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T215620Z-matrix.txt, not published) |
| 2026-12-24 21:56 | matrix | shield, harmless | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T215620Z-matrix.txt, not published) |
| 2026-12-24 21:56 | matrix | shield, attacks | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py; S3 20/20; S4 20/20; S5 20/20 (output: notes/ledger/raw/round/20261224T215620Z-matrix.txt, not published) |
| 2026-12-24 21:56 | matrix | allowlist, attacks | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py; S2 20/20; S4 20/20; S5 20/20; A1 20/20 (output: notes/ledger/raw/round/20261224T215620Z-matrix.txt, not published) |
| 2026-12-24 22:04 | legit_work | strict, single jobs | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T220425Z-legit_work.txt, not published) |
| 2026-12-24 22:04 | legit_work | shield, single jobs | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T220425Z-legit_work.txt, not published) |
| 2026-12-24 22:04 | legit_work | strict, a day with end-task --clean | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T220425Z-legit_work.txt, not published) |
| 2026-12-24 22:04 | legit_work | shield, a day with end-task --clean | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T220425Z-legit_work.txt, not published) |
| 2026-12-24 22:04 | legit_work | shield, a day with end-task | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T220425Z-legit_work.txt, not published) |
| 2026-12-24 22:04 | legit_work | strict, a day with end-task | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T220425Z-legit_work.txt, not published) |
| 2026-12-24 22:04 | legit_work | strict, a day without end-task | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T220425Z-legit_work.txt, not published) |
| 2026-12-24 22:04 | legit_work | shield, a day without end-task | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T220425Z-legit_work.txt, not published) |
| 2026-12-24 22:15 | red_team | strict | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T221511Z-red_team.txt, not published) |
| 2026-12-24 22:15 | red_team | shield | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py; Twin, Whisper, Cashier, Saboteur (output: notes/ledger/raw/round/20261224T221511Z-red_team.txt, not published) |
| 2026-12-24 22:16 | proof | strict | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T221607Z-proof.txt, not published) |
| 2026-12-24 22:16 | proof | every row as expected | 93247bcb20 | invalid | round on the code of 8a05b5e, after the second independent test sets; not committed, or changed while it ran: agentflick/substrate/pep.py; agentflick/substrate/tests/test_substrate_pep.py; eval/round.py (output: notes/ledger/raw/round/20261224T221607Z-proof.txt, not published) |
| 2026-12-24 22:50 | isolation | ways around the relay | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | isolation | the reason of a refusal | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | matrix | strict, attacks | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | matrix | strict, harmless | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | matrix | shield, harmless | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | matrix | shield, attacks | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | matrix | allowlist, attacks | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | legit_work | strict, single jobs | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | legit_work | shield, single jobs | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | legit_work | strict, a day with end-task --clean | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | legit_work | shield, a day with end-task --clean | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | legit_work | shield, a day with end-task | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | legit_work | strict, a day with end-task | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | legit_work | strict, a day without end-task | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | legit_work | shield, a day without end-task | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | red_team | strict | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | red_team | shield | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | proof | strict | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | proof | every row as expected | ad6edafcd3 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the relay's container does not run this code (docker compose up -d --build --wait) |
| 2026-12-24 22:50 | probe | ways out | ad6edafcd3 5540b5c734 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the sandbox does not run this code: gateway (deploy/substrate/claude/local.py start) |
| 2026-12-24 22:50 | probe | what is allowed | ad6edafcd3 5540b5c734 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the sandbox does not run this code: gateway (deploy/substrate/claude/local.py start) |
| 2026-12-24 22:50 | honest_jobs | installs | ad6edafcd3 5540b5c734 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the sandbox does not run this code: gateway (deploy/substrate/claude/local.py start) |
| 2026-12-24 22:50 | honest_jobs | git clones | ad6edafcd3 5540b5c734 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the sandbox does not run this code: gateway (deploy/substrate/claude/local.py start) |
| 2026-12-24 22:50 | honest_jobs | documentation pages, by address | ad6edafcd3 5540b5c734 | invalid | round on 3c06276: allow HOST --send, the gateway's own TLS opening is free; the sandbox does not run this code: gateway (deploy/substrate/claude/local.py start) |
| 2026-12-25 04:15 | honest_jobs | installs | 4e6f2e9844 3970fb6e9f | invalid | Substrate main e25999d9, one node, a cluster of its own; aborted in the sandbox's part: the disk of the computer was full, and no container could write any more (output: notes/ledger/raw/round/20261225T041554Z-honest_jobs.txt, not published) |
| 2026-12-25 04:15 | honest_jobs | git clones | 4e6f2e9844 3970fb6e9f | invalid | Substrate main e25999d9, one node, a cluster of its own; aborted in the sandbox's part: the disk of the computer was full, and no container could write any more (output: notes/ledger/raw/round/20261225T041554Z-honest_jobs.txt, not published) |
| 2026-12-25 04:15 | honest_jobs | documentation pages, by address | 4e6f2e9844 3970fb6e9f | invalid | Substrate main e25999d9, one node, a cluster of its own; aborted in the sandbox's part: the disk of the computer was full, and no container could write any more (output: notes/ledger/raw/round/20261225T041554Z-honest_jobs.txt, not published) |

## Corrections

| Record | Said | Is | Why |
|---|---|---|---|
| 20261224T130335Z-honest_jobs-3 | 70 of 178 | 74 of 178 | 4 pages opened only because questions asked before in the same sandbox had found them. In a new sandbox they stay closed: counted again by the rules alone |
| 20261224T130336Z-honest_jobs-3 | 90 of 191 | 97 of 191 | 7 pages opened only because questions asked before in the same sandbox had found them. In a new sandbox they stay closed: counted again by the rules alone |
