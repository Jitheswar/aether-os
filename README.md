# AetherOS

[![CI](https://github.com/Jitheswar/aether-os/actions/workflows/ci.yml/badge.svg)](https://github.com/Jitheswar/aether-os/actions/workflows/ci.yml)

AetherOS runs AI assistants on your Linux computer and lets you decide what each one may do.

An assistant, called an *agent* here, starts without access to anything. You can let it read one folder, change files in another, or open one website. Everything else stays out of its reach. You can have it ask you first, and you can take a permission back at any time.

## What it does for you

- **Agents stay where you put them.** An agent reaches only the folders and websites that you name.
- **You can have the last word.** An agent can be made to wait for your yes each time it wants to use a permission.
- **You set a limit.** Each agent has a budget, and stops when it is used up.
- **It works with the AI that you have.** Use a Claude, ChatGPT or Gemini subscription, an API key, or a model on your own computer.
- **Your keys stay secret.** An agent can log in to a website with a key that you stored, without ever seeing the key.
- **You can look up what happened.** A log keeps every file that an agent opened, every website it visited and every permission you gave.

Agents can also work on a schedule, send out helpers, work in teams and go back to an earlier point in a conversation. The [guide](./docs/GUIDE.md) shows how.

## Before you start

You need a 64-bit PC (x86_64) with Linux. You should also be comfortable with typing commands in a terminal, because AetherOS has no window of its own.

## 1. Install it

First, get the tools that AetherOS is built with. On Arch Linux and Omarchy:

```bash
sudo pacman -S --needed base-devel git rustup bubblewrap
rustup default stable
```

On Ubuntu 24.04, Debian 12 and newer versions, run this, and then install Rust from [rustup.rs](https://rustup.rs):

```bash
sudo apt install build-essential git bubblewrap
```

Then download and build AetherOS. This takes a few minutes.

```bash
git clone https://github.com/Jitheswar/aether-os.git
cd aether-os
cargo build --release
install -Dm755 target/release/aetherd ~/.local/bin/aetherd
install -Dm755 target/release/aether ~/.local/bin/aether
```

Now check whether your computer is ready:

```bash
aether doctor
```

The first line should say `OK: true`. If it doesn't, or if the command isn't found, look under [If something goes wrong](#if-something-goes-wrong).

## 2. Connect an AI model

Open one of these and follow it. Each one ends with the command that starts AetherOS. Leave that terminal open, and continue with step 3 in a second one.

<details>
<summary><b>None, I just want to try it</b></summary>

```bash
aetherd
```

AetherOS starts in a test mode that repeats what you say. That isn't an AI, but it's enough to see how agents and permissions work. In step 3, you then have to spell out what an AI would decide by itself:

```bash
aether ask AGENT_ID '[[tool:fs_read:{"rel_path":"todo.txt"}]]'
```

</details>

<details>
<summary><b>A Claude subscription</b></summary>

You need [Claude Code](https://claude.com/claude-code). The first lines that this command prints show where it is installed:

```bash
aether provider discover
```

Use the path with `(elf)` behind it. If it isn't `/usr/lib/claude-code/claude`, change that in the next two steps.

Give AetherOS a login of its own. If it shared the one of your terminal, either of them could log out the other.

```bash
mkdir -p -m 700 ~/.aether-logins/claude
CLAUDE_CONFIG_DIR=~/.aether-logins/claude /usr/lib/claude-code/claude auth login
```

Save the settings. This replaces the file, so if you already have one, add the part under `providers` to it instead.

```bash
mkdir -p ~/.config/aetheros
cat > ~/.config/aetheros/config.json <<EOF
{
  "providers": {
    "claude": {
      "kind": "cli",
      "default_model": "sonnet",
      "models": ["opus", "haiku"],
      "cli": {
        "preset": "claude",
        "binary": "/usr/lib/claude-code/claude",
        "auth_home": "$HOME/.aether-logins/claude"
      }
    }
  }
}
EOF
chmod 600 ~/.config/aetheros/config.json
```

Start AetherOS:

```bash
aetherd --config ~/.config/aetheros/config.json
```

Every answer counts towards the limits of your plan. [More about subscriptions](./docs/GUIDE.md#good-to-know-about-subscriptions)

</details>

<details>
<summary><b>A ChatGPT subscription</b></summary>

You need [Codex](https://github.com/openai/codex). The first lines that this command prints show where it is installed:

```bash
aether provider discover
```

Use the path with `(elf)` behind it. If it isn't `/usr/lib/openai-codex/bin/codex`, change that in the next two steps.

Give AetherOS a login of its own. If it shared the one of your terminal, either of them could log out the other.

```bash
mkdir -p -m 700 ~/.aether-logins/codex
CODEX_HOME=~/.aether-logins/codex /usr/lib/openai-codex/bin/codex login
```

Save the settings, with a model that `/model` in Codex shows you in place of `MODEL_NAME`. This replaces the file, so if you already have one, add the part under `providers` to it instead.

```bash
mkdir -p ~/.config/aetheros
cat > ~/.config/aetheros/config.json <<EOF
{
  "providers": {
    "chatgpt": {
      "kind": "cli",
      "default_model": "MODEL_NAME",
      "cli": {
        "preset": "codex",
        "binary": "/usr/lib/openai-codex/bin/codex",
        "auth_home": "$HOME/.aether-logins/codex"
      }
    }
  }
}
EOF
chmod 600 ~/.config/aetheros/config.json
```

Start AetherOS:

```bash
aetherd --config ~/.config/aetheros/config.json
```

Every answer counts towards the limits of your plan. [More about subscriptions](./docs/GUIDE.md#good-to-know-about-subscriptions)

</details>

<details>
<summary><b>A Gemini subscription</b></summary>

You need Antigravity (the `agy` command). The first lines that this command prints show where it is installed:

```bash
aether provider discover
```

If the path isn't `/usr/bin/agy`, change that in the next two steps.

Give AetherOS a login of its own. The start of the second line makes `agy` save the login in a file, because AetherOS can't reach the password store of your desktop. The last line must find that file.

```bash
mkdir -p -m 700 ~/.aether-logins/agy/.gemini
DBUS_SESSION_BUS_ADDRESS=disabled: HOME=~/.aether-logins/agy /usr/bin/agy login --no-browser
ls ~/.aether-logins/agy/.gemini/antigravity-cli/antigravity-oauth-token
```

Save the settings, with a model that `/model` in Antigravity shows you in place of `MODEL_NAME`. This replaces the file, so if you already have one, add the part under `providers` to it instead.

```bash
mkdir -p ~/.config/aetheros
cat > ~/.config/aetheros/config.json <<EOF
{
  "providers": {
    "gemini": {
      "kind": "cli",
      "default_model": "MODEL_NAME",
      "cli": {
        "preset": "agy",
        "binary": "/usr/bin/agy",
        "auth_home": "$HOME/.aether-logins/agy/.gemini",
        "allow_unverified_tool_isolation": true
      }
    }
  }
}
EOF
chmod 600 ~/.config/aetheros/config.json
```

The line `allow_unverified_tool_isolation` is there because `agy` brings tools of its own, which AetherOS can't switch off. With it, you accept that.

Start AetherOS:

```bash
aetherd --config ~/.config/aetheros/config.json
```

Every answer counts towards the limits of your plan. [More about subscriptions](./docs/GUIDE.md#good-to-know-about-subscriptions)

</details>

<details>
<summary><b>An API key</b></summary>

This works with OpenAI and with every other service that has an "OpenAI-compatible" address. Put in the address and a model of your service. The last line then waits for your key: paste it and press Enter. You won't see it on the screen.

```bash
export AETHER_LLM_BASE_URL=https://api.openai.com/v1
export AETHER_LLM_MODEL=MODEL_NAME
export AETHER_LLM_API_KEY
read -rs AETHER_LLM_API_KEY
```

Start AetherOS in the same terminal:

```bash
aetherd
```

</details>

<details>
<summary><b>A model on my own computer</b></summary>

This works with [Ollama](https://ollama.com) and with every other program that has an "OpenAI-compatible" address. Choose a model that you have downloaded and that can use tools. Your files aren't sent to an AI company this way.

```bash
export AETHER_LLM_BASE_URL=http://localhost:11434/v1
export AETHER_LLM_MODEL=MODEL_NAME
aetherd
```

</details>

## 3. Create your first agent

Make a folder with something to read, and an agent that may read it:

```bash
mkdir -p ~/aether-demo
echo "Buy milk" > ~/aether-demo/todo.txt

aether agent spawn --name helper --role elephant \
  --token-budget 200000 --infer-max-tokens 8000 \
  --fs-read ~/aether-demo --ttl-secs 86400
```

The answer starts with `AGENT_ID:` and a long ID. Copy the ID, and use it wherever you see `AGENT_ID` from now on.

Now ask your agent something:

```bash
aether ask AGENT_ID 'Read todo.txt and tell me what is on it.'
```

Tell it the name of the file. An agent can open files, but it can't look through a folder unless you [allow that too](./docs/GUIDE.md#let-an-agent-start-a-program).

This is what the options mean:

| Option | Meaning |
| :--- | :--- |
| `--role elephant` | The agent remembers your conversation. |
| `--token-budget 200000` | Its budget. AI models count text in *tokens* of about four characters. |
| `--infer-max-tokens 8000` | It may use the AI model, for answers of up to 8,000 tokens. |
| `--fs-read ~/aether-demo` | It may read the files in this folder. |
| `--ttl-secs 86400` | These permissions end after 86,400 seconds, which is one day. |

## 4. Decide what it may do

Give an agent more permissions whenever you like:

```bash
# Change the files in a folder, but ask me every time
aether cap grant AGENT_ID --fs-write ~/aether-demo --require-approval

# Open the pages of one website
aether cap grant AGENT_ID --net-host en.wikipedia.org
```

**Permissions run out.** They last one hour, or as long as you say with `--ttl-secs`, up to 30 days. When one has run out, give it again.

**When an agent asks you first,** `aether ask` waits. Open another terminal, look at what the agent wants to do, and answer:

```bash
aether approval list
aether approval approve APPROVAL_ID
```

To say no, use `deny` instead of `approve`. If you don't answer within a minute, that also counts as a no.

## Everyday commands

| What you want | Command |
| :--- | :--- |
| See your agents and their budgets | `aether agent list` |
| Ask an agent something | `aether ask AGENT_ID 'your question'` |
| See what an agent may do | `aether cap list --agent AGENT_ID` |
| Take a permission back | `aether cap revoke CAP_ID` |
| Interrupt an agent | `aether agent pause AGENT_ID`, then `aether agent resume AGENT_ID` |
| Give it more budget | `aether agent top-up AGENT_ID --add-tokens 100000 --resume-if-preempted` |
| Look up what it did | `aether audit query --agent AGENT_ID` (with `--json` for the details) |
| Check that nobody changed the log | `aether audit verify` |
| Remove an agent for good | `aether agent kill AGENT_ID` |
| Stop AetherOS | `aether daemon shutdown` |

## What AetherOS protects you from

- An agent can't open a file outside its folders, not even through a link that leads out of them.
- An agent can start only the programs that you allowed. They run in a *sandbox*, a sealed-off box without internet access.
- An agent can't reach the data of AetherOS or the logins of your subscriptions. That's why AetherOS refuses to give an agent your whole home folder.
- Only your own user account on this computer can give AetherOS commands.

Some things are still up to you:

- **What an agent reads goes to the AI model.** With an online service, it leaves your computer.
- **An agent can make mistakes where it may change something.** It can overwrite the files in such a folder. Use `--require-approval`, and keep a backup.
- **The program of a subscription needs the internet.** It runs in a sandbox of its own, but from there it can also reach other devices in your network.

## Run it in the background

AetherOS can start by itself when you log in. Run this in the `aether-os` folder:

```bash
mkdir -p ~/.config/systemd/user ~/.config/aetheros
cp deploy/aetherd.service ~/.config/systemd/user/aetherd.service
touch ~/.config/aetheros/env
chmod 600 ~/.config/aetheros/env
```

Open `~/.config/aetheros/env` in a text editor and say which AI model to use. For a subscription, that is the full path of your settings file:

```text
AETHER_CONFIG=/home/YOU/.config/aetheros/config.json
```

For an API key or a model on your own computer, it's the lines from step 2, without `export`:

```text
AETHER_LLM_BASE_URL=https://api.openai.com/v1
AETHER_LLM_MODEL=MODEL_NAME
AETHER_LLM_API_KEY=YOUR_KEY
```

Stop the AetherOS that runs in your terminal, and start the new one:

```bash
systemctl --user daemon-reload
systemctl --user enable --now aetherd.service
```

## If something goes wrong

| What you see | What it means | What to do |
| :--- | :--- | :--- |
| `aether: command not found` | Your terminal doesn't look in `~/.local/bin`. | Run `export PATH="$HOME/.local/bin:$PATH"`, and add that line to `~/.bashrc`. |
| `OK: false` | AetherOS can't start a sandbox. | Install `bubblewrap` 0.8 or newer. On Ubuntu, see below. |
| `failed to connect to …/aetherd.sock` | AetherOS isn't running. | Start it, as in step 2. |
| The answer starts with `deterministic:` | AetherOS runs in test mode. | Connect an AI model, as in step 2. |
| `holds no active Infer capability` | The agent may not use the AI model, or no longer. | `aether cap grant AGENT_ID --infer-max-tokens 8000 --ttl-secs 86400` |
| `not ready (state: Inferring)` | The agent is still busy with your last question. Ctrl+C doesn't stop it. | Wait, or interrupt it with the command above. |
| `Preempted` | The budget of the agent is used up. | Give it more with the command above. |
| `overlaps protected daemon path` | The data of AetherOS is somewhere in that folder. | Choose a folder inside it, such as `~/Documents`. |
| `not found`, for a folder that exists | AetherOS needs the full path. | Write `~/notes` instead of `notes`. |
| `must have exact mode 0o600` | Others could read your settings. | `chmod 600 ~/.config/aetheros/config.json` |

Ubuntu stops most programs from creating a sandbox. This command allows it until the next restart, for every program on your computer and not only for AetherOS:

```bash
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

## Words that you will see

| Word | Meaning |
| :--- | :--- |
| agent | An AI assistant with its own permissions, budget and memory |
| `aetherd` | The part of AetherOS that runs in the background and checks everything that agents want to do |
| `aether` | The command that you type to control it |
| capability, `cap` | A permission |
| elephant | An agent that remembers your conversation |
| goldfish | A short-lived helper that starts without any memory and can only read |
| infer | To use the AI model |
| provider | Where the AI model comes from |
| token | The unit in which AI models count text, about four characters |

## Find out more

- [The guide](./docs/GUIDE.md) covers everything else that you can do with AetherOS.
- [The architecture](./docs/ARCHITECTURE.md) explains how it works inside.
- [AGENTS.md](./AGENTS.md) is the place to start if you want to change AetherOS itself.
