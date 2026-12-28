# Claude Code in a sandbox on your Mac

Claude Code runs in an [Agent Substrate](https://github.com/agent-substrate/substrate) sandbox (gVisor) in a local Kubernetes cluster. Its only
way out is AgentFlick, in the mode `strict`. The sandbox holds no key, and nothing of your Mac is mounted into it.

This is for daily work of one person on one machine. It was tried on macOS with Docker Desktop; what was measured is in
[docs/substrate.md](../../../docs/substrate.md).

## Start

You need Docker Desktop, `git`, `kubectl` and Go (it builds two tools of Substrate, which publishes no binaries). macOS's own `python3` is enough.
Give Docker 8 GB of memory: the cluster takes about 2, and every sandbox may use 3, so two projects can be at work at the same time. What else you
run in Docker comes on top.

Put one key into the file `.env` at the top of this repository:

```
ANTHROPIC_API_KEY=...          # paid by use
CLAUDE_CODE_OAUTH_TOKEN=...    # or for a Claude subscription: `claude setup-token` prints it
```

Then, in the git project you want to work on:

```bash
<this repository>/deploy/substrate/claude/local.py start
```

The first time takes four to six minutes with a fast connection. After that it takes seconds, or two to three minutes if Docker was closed in between
or everything slept for a day.

| Command | What it does |
|---|---|
| `start [DIR] [-- CLAUDE ARGUMENTS]` | Opens Claude Code for the project. Every project has a sandbox of its own. If Claude still runs there you are back in it, and the arguments do not count |
| `start --fresh [DIR]` | The same with a new sandbox. Do this after you have updated this repository |
| `fetch [DIR]` | Brings the agent's work into your repository without ending anything |
| `why` | What was refused lately, and why |
| `allow HOST`, `allow https://ADDRESS` | Lets the agents read a host, or this one page |
| `allow HOST --send` | Lets them send something there too: about ten small messages (4 KB) from one `start` to the next, 64 KB from one sandbox |
| `stop` | Puts everything to sleep, with whatever runs in it, in a second. `start` goes on from there |
| `remove` | Deletes everything that was made here |

If Claude says `Please run /login`, the key in `.env` is wrong or has run out. Put a new one there, leave with `/exit`, and `start`. `/login` itself
does not work in the sandbox.

Leave Claude with `/exit`: the sandbox then sleeps. Close the window, or press `Ctrl-b d`, and Claude goes on working. The cluster around it takes a
fifth of one processor core and about 2 GB of Docker's memory all the time: `stop` frees the processor, and closing Docker after it the memory too.

## Your code goes in and out through git

- **In:** the commits of the branch you are on, with their whole history. Files that are not committed or are ignored by git, such as `.env`, stay
  on your Mac. A secret that was ever committed to this branch goes in, and so do the name and the e-mail address that git has for you. Submodules and
  Git LFS files do not. Nor do tags, in either direction: a build that finds its version with `git describe` finds none in there.
- **Out:** the agent's branches as `agentflick/<branch>`, and its files as they are now, committed or not, as `agentflick/now`. This happens every two
  minutes and at the end. Nothing is checked out or merged: `git diff ...agentflick/main` shows the work, `git merge agentflick/main` takes it.
  What git ignores in there stays in there. So do a git repository that the agent makes inside the project, files over 50 MB until they are committed,
  branches whose names a Mac takes for one (`main` and `Main`), what your git refuses because it is broken (the reason is in `~/.agentflick/log`), and all
  but the 100 branches worked on last: `start` and `fetch` name them.
- `start` and `fetch` also name the files that could run something on your Mac or in your CI once you merge or push them: files with a name known for that, programs
  links and submodules (a diff shows only which commit a submodule points to). Read those first. Not every such name is known, and any code you run runs with your rights.
- Push from your Mac: what you have merged, or one of the agent's branches as it is, `git push origin agentflick/BRANCH:refs/heads/BRANCH`. The sandbox
  has no login for GitHub or anything else, and needs none.
- In a worktree of git, and if you have a remote called `agentflick`, the names begin with `agentflick-` and six characters instead.

## When the Mac sleeps, and when Docker is closed

- **The Mac sleeps:** everything stands still and goes on afterwards. After more than five minutes of it the sandbox is put to sleep and woken up once,
  within half a minute: it needs a new certificate for its way out. Claude goes on, but a download or an answer that was under way breaks off: tell it to go on.
- **Docker is closed after `stop` or after `/exit`:** nothing is lost.
- **Docker is closed, or crashes, while Claude works:** the sandbox goes back to its last sleep. The conversation since then is lost, and so is
  what changed in the files in the last two minutes. The rest is in your repository as `agentflick/kept-...`; `git update-ref -d refs/agentflick/kept-...`
  deletes one of these.

## What the agent can and cannot do

Assume that the agent was fooled by something it read. Then it still

- **cannot upload anything, unless you allowed it for a host with `--send`, and does not have your key.** It reaches only the hosts in [hosts.txt](hosts.txt) and `~/.agentflick/hosts`, and pages on other hosts that
  Anthropic's web search returned to it or that a package names in its registry (and the folders above them), and only to read. It cannot choose another port or protocol, or use name servers, your home
  network, your Mac, or the cluster itself. The key is put into questions to the model by the gateway, outside the sandbox. To the model go only
  questions, and none that makes the provider open an address.
- **can put something harmful into the code it gives you.** Read before you merge or push.
- **can carry data out through a host on your list,** in the addresses that it reads there. Nothing limits how much, and whoever runs the host sees it.
  The hosts in hosts.txt were chosen so that nobody else does, not the owners of the packages, repositories and pages there either. A little is public
  all the same: PyPI publishes every download and every look at a package in its index, npm how many downloads there were, and GitHub counts clones.
  Each of them can mean a few bits.
- **can carry a little out through a page that its search returned or that a package names,** because its owner may be anybody. The agent cannot write the
  address, only choose among those that it was given, and when: a few bytes with every page, and at most 512 pages from one `start` to the next.
- **can send what it wants to a host that you allowed with `--send`,** up to those 4 KB. Nobody looks at what it is.
- **can use up your credit at the model,** and fill your disk: what it leaves in the project comes into your repository.
- **writes to your terminal.** Do not trust a message there that asks for a password. If your terminal can let programs use the clipboard
  (OSC 52), turn that off.

See for yourself: `probe.py` tries 27 ways out from inside your sandbox, among them raw sockets, DNS, QUIC, ping, your Mac and an upload to the model's
host. Each is tried from an unprotected container first, to show that it would work there.

The model's provider sees your code, as with Claude Code anywhere.

Before you `allow` a host, ask who can see what is read there: an address can hold a page of your code. A host with a guest book, a log that others can read, or one that opens addresses for you
(a translator, an archive, `proxy.golang.org`) is a way out. If the agent asks you for a host, that is a request from whoever wrote what it read last.
Before you add `--send`, ask who has an account there: a chat, a code host or a form shows what arrives to others too. A hook or an API of your own does not.

Claude Code asks for permission as usual. Its auto mode works through the gateway. The sandbox is a reason to skip the questions with
`start . -- --dangerously-skip-permissions`; that is your decision, and nothing here sets it.

## Good to know

- **Web pages:** Claude reads the hosts in [hosts.txt](hosts.txt), among them all sites at `github.io` and Read the Docs, and what its own web search
  finds, on any host. It treats an address that you give it the same way, and searches first. The documentation, the homepage and the source that a
  package names at PyPI or npm open once Claude has looked the package up. Any other page is refused: `allow https://ADDRESS` opens this one page,
  `allow HOST` its whole host.
- **An API or a hook of yours:** `allow HOST --send`. Each request there counts, reading too: its address, headers and body, and about 100 bytes around them. After
  4 KB AgentFlick refuses the next one and says so. Leave Claude with `/exit` and `start` again for 4 KB more; after 64 KB only `start --fresh` gives
  more. For the hosts in hosts.txt there is no `--send`.
- **Git hosts:** Claude can clone from GitHub, gitlab.com and codeberg.org. Any other one needs `allow HOST` first.
- **A page the agent started:** `ssh -N -F ~/.agentflick/ssh_config -L 3000:localhost:3000 NAME`, where `NAME` is the sandbox's name in `why` or in
  `~/.agentflick/known_hosts`. To your browser this page is `localhost`, so it can read the cookies of your own pages there. Use a private window.
- **Your own Claude settings, skills and MCP servers** are not copied. Those in the project's `.claude` directory are there. If yours leave
  `Co-Authored-By` out of commits, put `{"attribution": {"commit": "", "pr": ""}}` into the project's `.claude/settings.json` too. What Claude is told
  about the sandbox is in [sandbox.md](sandbox.md).
- **To copy text from Claude's screen,** press `Ctrl-b`, then `m`: the screen stands still, and the mouse selects as in any other window. `q` goes back.
- **What needs more of Anthropic than the model is off,** such as artifacts, remote control and `/ultrareview`; `/status` names more.
- **A file that git does not carry,** such as a screenshot: `scp -F ~/.agentflick/ssh_config FILE NAME:`, and tell Claude that it is in its home directory.
- **Languages:** Node 24, Python 3.13 and a C++ compiler are in there. What else you need goes into the [Dockerfile](Dockerfile), before its last line. Then
  `allow` the host its packages come from, and `start --fresh`. These two lines add Flutter (3 GB), whose packages come from `pub.dev`. It can then
  analyze and test; an app for a phone is still built on your Mac.

  ```Dockerfile
  RUN git clone -q --depth 1 -b stable https://github.com/flutter/flutter ~/flutter && ~/flutter/bin/flutter config --no-analytics && ~/flutter/bin/flutter precache --linux
  ENV PATH=/home/dev/flutter/bin:$PATH
  ```
- **Go modules** cannot be downloaded in there: `proxy.golang.org` publishes which modules it was asked for. Commit `vendor/`.
- **Memory:** a command that needs more than there is gets ended (`Terminated`), and Claude goes on. One that takes 3 GB within a moment can still
  end the sandbox with it; `start` then goes back to its last sleep. For more, change `memoryBytes` in [template.yaml](template.yaml), and `start --fresh`.
- **Disk:** Docker takes about 5 GB for a new installation, and up to 2 GB more each time the sandbox's image changes. `remove` gives back all but about 3.
  What Claude installs comes on top. When the Mac's disk is full, no container on it works any more, until you make room and restart Docker: with less
  than 5 GB free, `start` asks first.
- **If you move the project** to another directory, it gets a new sandbox. The old one stays until `remove`.
- **`npm audit`** is off in the sandbox, because it sends the list of your packages.

## What this changes on your Mac

- Docker: a kind cluster `agentflick`, the container `kind-registry` (kind's usual local registry, shared with your other kind clusters), and images.
- `~/.agentflick`: Substrate's tools, an SSH key for the sandboxes only, the hosts you allowed, a log.
- In your projects: git refs under `refs/remotes/agentflick/` and `refs/agentflick/`.

It does not touch `~/.kube`, `~/.ssh`, your network settings or your shell. Everything listens for this Mac only (`127.0.0.1` and `::1`). `remove`
deletes the first two. The registry stays if you have another kind cluster, and in it a copy of the images. The refs stay, because they hold work.

The key lies in the cluster's own store, inside Docker, and is replaced by every `start`. After `remove` it is gone from there.
