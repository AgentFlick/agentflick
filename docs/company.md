# AgentFlick in a company

For whoever decides about it, installs it and runs it. This page puts the steps in order and says what has been tried and what has not. How each part works stands
in the pages that it names.

## What you get

AgentFlick stands between your agents and the network. An agent that a web page or a mail has fooled can still try to give something away. What it has read, how much
it may send and to whom has a limit then, and where no rule can tell, a person is asked. **It limits leaks and does not rule them out.** Read
[what it does not protect against](../README.md#what-it-does-not-protect-against) before you decide.

| Question | Answer |
|---|---|
| What has to be there? | Kubernetes 1.36 or newer with Agent Substrate v1.1.0. For agents on one machine with Docker there is [install.md](install.md); it has no second gateway |
| What if a gateway fails? | A second one goes on within seconds, with all that the first one knew. If both are gone no agent gets out ([measured](substrate.md#6-two-pods-updates-crashes-lost-nodes)) |
| What holds from the first request on? | Everything: a host that is not on your list counts as foreign, and once an agent has read something from outside, a tool call that does something waits for a person |
| Who allowed what? | It is in the log, with the name by which Kubernetes knows the person ([who says yes](substrate.md#who-says-yes)) |
| What does it see of our data? | Names of hosts, sizes and times. For hosts with an `https` rule also the content; of that it writes down which tool was called and who gets something by it ([privacy.md](privacy.md)) |
| How many agents can it carry? | One process does the work for all actors of a cluster. On a laptop (M2) 20 agents asked 63,152 times in five minutes, without a wrong answer |
| How much memory? | Each of the two pods asks for 256 MiB and has no limit; its node should have 4 GB or more. If your cluster wants one: `--set resources.limits.memory=2Gi`. With less an agent may have fewer connections open at the same time, so that one alone cannot use it up ([how much](architecture.md#one-agents-share-of-the-relay)) |
| Which protocols? | HTTP/1.1, HTTP/2 and gRPC, always over TLS. For gRPC with private data take the way that is called replace ([why](substrate.md#grpc-in-augment)) |
| Has it run in a managed cloud? | **No.** All trials were on kind clusters of one and three nodes, the amd64 image under emulation and, on one node, on GitHub's machines. What is known to be different on Amazon's network is taken care of but not tried. Step 1 below shows in a minute whether it holds in yours |
| Has a security team from outside looked at it? | **No.** What they need is in [security-review.md](security-review.md) |
| Who helps? | The [issues](https://github.com/AgentFlick/agentflick/issues) of the repository. This is a young open-source project without a support contract, and only the newest version gets security fixes ([SECURITY.md](../SECURITY.md)) |

## The way in

1. **A test cluster first**, as much like the real one as you can: the same cloud, the same network plugin, more than one node. Choose
   [replace or augment](substrate.md#1-choose), install it, and run [`check.py`](substrate.md#3c-does-it-hold) with `--failover`. It behaves like a fooled agent and says
   `ok` or `FAILED` line by line. Go on when every line says `ok`.
2. **The address list.** Ask the owner of each system two things: is something in it that must not get out, and can strangers write there?
   [Section 2](substrate.md#2-address-list-both-ways) says which zone follows from that. This list decides more than every other setting: with a private system missing
   in it, nothing protects that system.
3. **Keys** belong into the gateway, not into the agent ([section 5](substrate.md#5-keys-the-agent-never-holds-optional-recommended-if-agents-use-api-keys)). A
   fooled agent cannot give away what it does not have.
4. **A trial with real work:** one team, `--set relayMode=shield`, a normal week. It protects nearly nothing, and its log shows what `strict` would have refused
   ([section 4](substrate.md#4-a-trial-then-enforce)). Complete the list until only that is left what you want stopped.
5. **Say what your tools do.** `ctl tools` writes a first list for you to correct. It decides how often people are asked: of 97 everyday jobs 63 had to ask with nothing
   said, and 40 with such a list and the text of the task ([measured](substrate.md#4-a-trial-then-enforce)).
6. **Choose who says yes**, at least two people, and give them the role `agentflick-approver` and nothing else. What they should look at: who gets it, what goes out, and
   where the agent has just read something. A yes to a mail that a web page has asked for is the leak.
7. **Enforce:** `--set relayMode=strict`, then `check.py` again. The mode is one for the whole cluster. The next team begins at step 2, with its trial in the test
   cluster.

## Who does what

| Who | Does | Needs |
|---|---|---|
| Whoever runs the cluster | installs, updates, looks after the two pods | Helm in `ate-system` |
| Security | the address list, the tools, the alarms | the values of the chart, the pods' log |
| Those who say yes | answer questions | the role `agentflick-approver` |
| The teams | say which hosts and tools their agents need | nothing |

**Whoever may enter pods in `ate-system`, change its objects or read its Secrets can switch AgentFlick off, or read the key that signs for the hosts.** Give these rights
to as few people as those over your firewall, and never to an agent. The same goes for whoever may write `EgressPolicy` objects: these say which hosts there are for
an actor.

## What to watch

The output of the pods has a line of JSON for each event ([event-schema.md](event-schema.md)); let your log collector keep it. Set an alarm on:

| Sign | It means | Do |
|---|---|---|
| the StatefulSet has less than two ready pods for some minutes | nobody could take over now | `kubectl -n ate-system describe pod`, then the pod's log |
| `NOT PROTECTING` in the log | the address list names no host with private data | complete the list |
| `"ev": "admin"` with `"reason": "mode"` | somebody has changed the mode; `mode` is the new one | ask whoever `by` names |
| `"reason": "canary"`, `"quarantine"` | an agent has touched a bait, or was cut again and again | look at what it has read; its session stays closed until you lift that |
| `"ev": "anomaly"` with `refusals`, `new_hosts`, `bytes` | an agent does something it does not usually do | the same |
| `"ev": "anomaly"` with `unlisted_key`, `unnamed_tools`, `write_paths_unset` | a host, a tool or a git server is missing in your settings | add it |
| `"ev": "anomaly"` with `answer_shape`, `cleaned` | a reader agent said more than it may, or your cleaner took something out: a stranger's text may hold instructions | look at the text at its source; `not_cleaned` means that the cleaner does not work |
| `kubectl -n ate-system get questions` shows old ones | nobody answers, and the agents wait | see step 6 |

After every update of Kubernetes, Substrate, the network or AgentFlick: `check.py`.

## When something goes wrong

- **An agent is refused what it needs.** The answer that it got and the log have the reason. A person can say yes to this once, and the list or the tools are the place for always.
  If the answer says that the gateway did not see how the agent began, start the agent afresh: it was there before the gateway, or came in its first half minute.
- **Work stands still and nobody knows why.** Back to the trial: the `helm upgrade` of [section 4](substrate.md#4-a-trial-then-enforce) with `--set relayMode=shield`. Work goes on,
  and hardly anything is protected until you go back.
- **Nothing gets out at all.** Then neither of the two pods is at work, or Substrate's API server does not answer them (`control_plane_error` in the log):
  `kubectl -n ate-system get pods,lease` and their log. That is on purpose, there is no way around the gateway.
- **An update was a mistake.** `helm rollback agentflick <revision> -n ate-system`.
- **You have found a hole in it.** [SECURITY.md](../SECURITY.md), please not in an issue.

## Before you say yes

These stay open whatever you set, and each of them should be all right for you:

- When it has read something from outside and something private, a fooled agent can still send 4 KB per task to a service on your list, and 256 KB to your own systems.
  A password fits into that.
- To the model provider it can say everything. Whoever may read there can read it.
- Whoever you have named as known, or the task has named, can be sent anything.
- What an agent answers to whoever talks to it does not pass AgentFlick.
- The data in one process belongs to one identity. Two tasks that should not know of each other need two actors.
