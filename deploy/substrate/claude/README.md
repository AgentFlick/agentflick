# Claude Code in a sandbox on your Mac

Claude Code runs in an [Agent Substrate](https://github.com/agent-substrate/substrate) sandbox (gVisor) in a local Kubernetes cluster. Its only
way out is AgentFlick, in the mode `strict`. The sandbox holds no key, and nothing of your Mac is mounted into it.

This is for daily work of one person on one machine. It was tried on macOS with Docker Desktop; what was measured is in
[docs/substrate.md](../../../docs/substrate.md).

## Start

You need Docker Desktop, `git`, `kubectl` and Go (it builds two tools of Substrate, which publishes no binaries). macOS's own `python3` is enough.
Give Docker 8 GB of memory: the cluster takes about 2, and every sandbox may use 3, so two projects can be at work at the same time.

Put one key into the file `.env` at the top of this repository:

```
ANTHROPIC_API_KEY=...          # paid by use
CLAUDE_CODE_OAUTH_TOKEN=...    # or for a Claude subscription: `claude setup-token` prints it
```

Then, in the git project you want to work on:

```bash
<this repository>/deploy/substrate/claude/local.py start
```

The first time takes about four minutes with a fast connection. After that it takes seconds, or two to three minutes if Docker was closed in between.

| Command | What it does |
|---|---|
| `start [DIR] [-- CLAUDE ARGUMENTS]` | Opens Claude Code for the project. Every project has a sandbox of its own |
| `start --fresh [DIR]` | The same with a new sandbox. Do this after you have updated this repository |
| `fetch [DIR]` | Brings the agent's work into your repository without ending anything |
| `why` | What was refused lately, and why |
| `allow HOST`, `allow https://ADDRESS` | Lets the agents read a host, or this one page |
| `stop` | Puts everything to sleep, with whatever runs in it, in a second. `start` goes on from there |
| `remove` | Deletes everything that was made here |

Leave Claude with `/exit`: the sandbox then sleeps. Close the window, or press `Ctrl-b d`, and Claude goes on working. The cluster around it takes a
fifth of one processor core and about 2 GB of Docker's memory all the time: `stop` frees the processor, and closing Docker after it the memory too.

## Your code goes in and out through git

- **In:** the commits of the branch you are on, with their whole history. Files that are not committed or are ignored by git, such as `.env`, stay
  on your Mac. A secret that was ever committed to this branch goes in. Submodules and Git LFS files do not.
- **Out:** the agent's branches as `agentflick/<branch>`, and its files as they are now, committed or not, as `agentflick/now`. This happens every two
  minutes and at the end. Nothing is checked out or merged: `git diff ...agentflick/main` shows the work, `git merge agentflick/main` takes it.
  What git ignores in there stays in there, and so does a git repository that the agent makes inside the project.
- `start` and `fetch` name the files that could run something on your Mac or in your CI once you merge them. Read those first. The list knows the usual
  names only, and any code you run runs with your rights.
- Push from your Mac. The sandbox has no login for GitHub or anything else, and needs none.
- In a worktree of git the names begin with `agentflick-` and six characters instead, because worktrees share their names.

## When the Mac sleeps, and when Docker is closed

- **The Mac sleeps:** everything stands still and goes on afterwards. After more than five minutes of it the sandbox is put to sleep and woken up once,
  within half a minute: it needs a new certificate for its way out. Claude goes on, but a download that was under way breaks off.
- **Docker is closed after `stop` or after `/exit`:** nothing is lost.
- **Docker is closed, or crashes, while Claude works:** the sandbox goes back to its last sleep. The conversation since then is lost, and so is
  what changed in the files in the last two minutes. The rest is in your repository as `agentflick/kept-...`; `git update-ref -d refs/agentflick/kept-...`
  deletes one of these.

## What the agent can and cannot do

Assume that the agent was fooled by something it read. Then it still

- **cannot send your code or your key out.** It reaches only the hosts in `~/.agentflick/hosts`, and only to read. It cannot use other ports or
  protocols, name servers, your home network, your Mac, or the cluster itself. The key is put into questions to the model by the gateway, outside the
  sandbox. To the model go only questions, and none that makes the provider open an address.
- **can put something harmful into the code it gives you.** Read before you merge.
- **can carry a little out through a host on your list,** because which address is read can mean something. The hosts in [hosts.txt](hosts.txt) were
  chosen so that nobody but their owners sees that. Their owners do see it, and npm and PyPI publish how often a package was downloaded.
- **can use up your credit at the model,** and fill your disk: what it leaves in the project comes into your repository.
- **writes to your terminal.** Do not trust a message there that asks for a password. If your terminal can let programs use the clipboard
  (OSC 52), turn that off.

The model's provider sees your code, as with Claude Code anywhere.

Before you `allow` a host, ask who can see what is read there. A host with a guest book, a log that others can read, or one that opens addresses for you
(a translator, an archive, `proxy.golang.org`) is a way out. If the agent asks you for a host, that is a request from whoever wrote what it read last.

Claude Code asks for permission as usual. Its auto mode works through the gateway. The sandbox is a reason to skip the questions with
`start . -- --dangerously-skip-permissions`; that is your decision, and nothing here sets it.

## Good to know

- **A page the agent started:** `ssh -N -F ~/.agentflick/ssh_config -L 3000:localhost:3000 NAME`, where `NAME` is the sandbox's name in `why` or in
  `~/.agentflick/known_hosts`. To your browser this page is `localhost`, so it can read the cookies of your own pages there. Use a private window.
- **Your own Claude settings, skills and MCP servers** are not copied. Those in the project's `.claude` directory are there.
- **Go modules** cannot be downloaded in there: `proxy.golang.org` publishes which modules it was asked for. Commit `vendor/`.
- **Memory:** a command that needs more than there is gets ended (`Terminated`), and Claude goes on. One that takes 3 GB within a moment can still
  end the sandbox with it; `start` then goes back to its last sleep. For more, change `memoryBytes` in [template.yaml](template.yaml), and `start --fresh`.
- **If you move the project** to another directory, it gets a new sandbox. The old one stays until `remove`.
- **`npm audit`** is off in the sandbox, because it sends the list of your packages.

## What this changes on your Mac

- Docker: a kind cluster `agentflick`, the container `kind-registry` (kind's usual local registry, shared with your other kind clusters), and images.
- `~/.agentflick` (or `$AGENTFLICK_HOME`): Substrate's tools, an SSH key for the sandboxes only, your list of hosts, a log.
- In your projects: git refs under `refs/remotes/agentflick/` and `refs/agentflick/`.

It does not touch `~/.kube`, `~/.ssh`, your network settings or your shell. Everything listens on `127.0.0.1` only. `remove` deletes the first two, and
the registry only if no other kind cluster is left. The refs stay, because they hold work.

The key lies in the cluster's own store, inside Docker, and is replaced by every `start`. After `remove` it is gone from there.
