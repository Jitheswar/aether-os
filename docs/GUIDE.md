# AetherOS guide

This guide continues where the [README](../README.md) ends. Replace the words in capitals, such as `AGENT_ID` and `/home/YOU`, with your own values. Every command lists its options if you add `--help`, for example `aether cap grant --help`.

- [The settings file](#the-settings-file)
- [Good to know about subscriptions](#good-to-know-about-subscriptions)
- [Choose a model and an effort level](#choose-a-model-and-an-effort-level)
- [All permissions](#all-permissions)
- [Let an agent start a program](#let-an-agent-start-a-program)
- [Let an agent log in to a website](#let-an-agent-log-in-to-a-website)
- [Schedules, helpers, teams and going back](#schedules-helpers-teams-and-going-back)
- [The log](#the-log)
- [Backups and cleaning up](#backups-and-cleaning-up)
- [See how AetherOS is doing](#see-how-aetheros-is-doing)

## The settings file

AetherOS reads its settings from a file if you name one, with `aetherd --config FILE` or in the environment variable `AETHER_CONFIG`. Nobody else may be able to read that file, so run `chmod 600 FILE`. Otherwise AetherOS doesn't start.

Each entry under `providers` is a *profile*, which is one way to reach an AI model. This file has two. The second one takes over when the first one can't answer, for example because your plan has reached its limit:

```json
{
  "default_provider": "claude",
  "providers": {
    "claude": {
      "kind": "cli",
      "default_model": "sonnet",
      "fallback_provider": "api",
      "fallback_model": "MODEL_NAME",
      "cli": {
        "preset": "claude",
        "binary": "/usr/lib/claude-code/claude",
        "auth_home": "/home/YOU/.aether-logins/claude"
      }
    },
    "api": {
      "kind": "openai",
      "base_url": "https://api.openai.com/v1",
      "api_key_env": "OPENAI_API_KEY",
      "default_model": "MODEL_NAME"
    }
  }
}
```

- With more than one profile, `default_provider` says which one is used when nobody chooses.
- Keys don't go into this file. `api_key_env` is the name of an environment variable that holds the key, and AetherOS doesn't start without it.
- The second profile takes over only if the agent may use its model.
- `aetherd --provider …` switches off all profiles in the file.

AetherOS reads the file when it starts. After a change, stop it with `aether daemon shutdown` and start it again.

## Good to know about subscriptions

With a subscription, AetherOS runs the vendor's own program (`claude`, `codex` or `agy`) for every step of an answer.

- **Every step counts against your plan.** An agent often needs several steps for one answer, for example to open a file first.
- **Claude needs a larger budget.** Each step also carries about 5,000 tokens of instructions that `claude` brings. A budget of 4,096 tokens, which an agent gets if you don't set one, is used up after one step. Give such an agent at least 40,000. With `codex`, a step starts at about 1,200 tokens.
- **AetherOS needs a login of its own.** Such a program renews its login while it runs, so if AetherOS shared the one of your terminal, either of them could log out the other. The program can also change the settings in its login directory, and if that were yours, you would use them outside the sandbox the next time you start the program yourself.
- **The program can use your network.** It runs in a sandbox that holds its login and nothing else of yours, but the sandbox shares the network of your computer. The program can reach other programs on it and devices in your home network. The website permissions of your agents don't apply to it.
- **The tools that the program brings are switched off where that's possible.** `claude` has one option for all of them. For `codex`, AetherOS switches them off one by one, along with the apps that you connected to your ChatGPT account, such as your mail. A later version could bring one that AetherOS doesn't know. If `codex` reports that it used a tool, AetherOS throws the answer away. With `agy` and with programs of your own (`"preset": "custom"`), AetherOS switches off nothing, so you have to accept that with `"allow_unverified_tool_isolation": true`. Of these programs, goldfish agents can use only `claude`.
- **The login directory is shared.** What such a program leaves there is still there at the next run, which can be another agent's. Only the conversations that `agy` saves are thrown away after each run.
- **Agents can't reach a login directory.** AetherOS refuses a permission for it, for anything in it and for any folder around it, even if you gave the permission before you added the profile.
- **Agents can't replace what AetherOS runs.** They don't get a folder to write to if the program of a subscription, `bwrap`, `systemd-run` or your settings file is anywhere in it. So if you installed such a program yourself, keep it out of the folders that agents work in.
- **AetherOS checks the login directory when it starts.** Only you may have access to it (`chmod 700`), and the program itself can't be inside it, as older versions of Claude are in `~/.claude/local`.

If something fails, look at `LAST_ERR` in `aether provider list`, and at `aether audit query --event-type CliInference`.

## Choose a model and an effort level

The effort level is how much a model thinks before it answers. Higher levels are better at hard problems, but slower, and they use up more tokens or more of your plan. `aether provider list` shows which models and levels each profile has.

```bash
# For a new agent
aether agent spawn --name coder --role elephant --token-budget 200000 \
  --infer-max-tokens 16000 --model opus --effort high

# For one question
aether ask AGENT_ID 'What is the capital of France?' --model haiku
aether ask AGENT_ID 'Find the mistake in this plan' --effort max

# For the same agent from now on
aether agent set-model AGENT_ID --model sonnet --effort medium
```

`agent fork`, `agent delegate` and `vcm compact` have the same two options, and the tasks of `agent delegate-swarm` have `model` and `effort` fields.

In the settings file, a profile names what is used when nobody chooses, and which other models it has:

```json
"claude": {
  "kind": "cli",
  "default_model": "sonnet",
  "default_effort": "medium",
  "models": ["opus", "haiku"],
  "cli": { "preset": "claude", "binary": "/usr/lib/claude-code/claude", "auth_home": "/home/YOU/.aether-logins/claude" }
}
```

A model that no profile lists goes to the default profile. Without profiles, the environment variables `AETHER_LLM_MODEL` and `AETHER_LLM_EFFORT` set the defaults.

| Profile | Levels | If nobody chooses one |
| :--- | :--- | :--- |
| `openai` (every API) | `none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max` | The API decides |
| `claude` | `low`, `medium`, `high`, `xhigh`, `max` | Claude Code decides |
| `codex` | `none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max` | `medium` |
| `agy` | `none`, `low`, `medium`, `high`, `xhigh`, `max` | Antigravity decides |
| `custom` | All, if `{effort}` is one of the profile's `args`, or else none | With `{effort}`, the profile must have a `default_effort` |

Not every model has every level of its profile. `claude` then takes the next lower level that the model has. `codex` and `agy` refuse, and you see that as an error. An API may do either, or ignore the level.

- `--model` without `--effort` means the default level of that model, even if the agent has another one. So `set-model AGENT_ID --model sonnet` also goes back to the default.
- Helpers that an agent starts itself get its model and effort level. If the agent names another model for one, that gets the default level.
- On an API, the thinking counts towards `--infer-max-tokens`. If that is too low for the level, the model never gets to its answer, and you see an error that says so.
- On an API, the level goes out as `reasoning_effort`, which models that don't think may refuse. `default_effort` counts for every model of a profile, so put those models into a profile of their own.
- On an API, a request without a level has a `temperature`. If a model that thinks refuses it, choose a level.

## All permissions

Each line is one permission. Give it with `aether cap grant AGENT_ID` and the option, or give several at once to a new agent with `aether agent spawn`.

| The agent may … | Option |
| :--- | :--- |
| use the AI model | `--infer-max-tokens 8000`, and `--infer-model MODEL_NAME` if it's only for certain models |
| read the files in a folder | `--fs-read FOLDER` |
| change the files in a folder | `--fs-write FOLDER` |
| search the files in a folder | `--semfs-query FOLDER`, after `aether semfs index FOLDER` |
| open the pages of a website | `--net-host example.com`, and `--net-methods get,post` if it may also send something |
| start helpers | `--delegate-max-children 3 --delegate-max-budget 50000` |
| start a program | See [Let an agent start a program](#let-an-agent-start-a-program) |
| use a stored key | See [Let an agent log in to a website](#let-an-agent-log-in-to-a-website) |
| use the board of a team | See [Schedules, helpers, teams and going back](#schedules-helpers-teams-and-going-back) |

A website is open to the agent only over an encrypted connection on the usual port, 443. `--net-port` names another port, and `--net-allow-http` also allows connections without encryption.

These options go with every permission:

| Option | Meaning |
| :--- | :--- |
| `--ttl-secs 86400` | It ends after this many seconds. Without this, that's after one hour, and it can't be more than 30 days. |
| `--require-approval` | The agent asks you each time. |
| `--max-calls-per-minute 10` | The agent can use it only this often. |

An agent that remembers your conversation is an *elephant*. A *goldfish* (`--role goldfish`) starts without any memory and can only read. It can't get permissions to change files, start programs or helpers, use stored keys or send something to a website.

## Let an agent start a program

This lets an agent look through a folder with `ls`. Write out the full paths here:

```bash
aether cap grant AGENT_ID --scope-json '{
  "Exec": {
    "allowed_bins": ["/usr/bin/ls"],
    "workdir": "/home/YOU/aether-demo",
    "ro_binds": ["/home/YOU/aether-demo"],
    "rw_binds": []
  }
}'
```

The program sees your system's own programs, the folders in `ro_binds`, which it can read, and those in `rw_binds`, which it can change. It has no internet access.

## Let an agent log in to a website

Store the key first. The first line waits for you to paste it and press Enter, without showing it:

```bash
read -rs KEY
printf '%s' "$KEY" | aether secret set my_site --stdin
unset KEY
```

Then let an agent visit the website, and use the key there:

```bash
aether cap grant AGENT_ID --net-host api.example.com
aether cap grant AGENT_ID --secret-name my_site --secret-host api.example.com --secret-scheme Bearer
```

The agent asks for the key by its name and never sees it. AetherOS adds it to the request (`Authorization: Bearer …`), only for this website and only over an encrypted connection. It also takes the key out of the answer, in case the website repeats it.

`aether secret list` shows which keys you stored, but not the keys themselves. `aether secret delete my_site` removes one.

## Schedules, helpers, teams and going back

**Schedules.** An agent can get a question from you again and again, or once at a later time. The answers stay in its conversation, so ask it about them when you like. It needs permissions that last as long as the schedule.

```bash
# Every hour (3,600,000 milliseconds)
aether trigger create --agent AGENT_ID --name hourly --interval-ms 3600000 \
  --prompt 'Read todo.txt and note what is new.'

# Once, in ten minutes
aether trigger create --agent AGENT_ID --name once --one-shot-delay-ms 600000 \
  --prompt 'Read todo.txt and note what is new.'

aether trigger list
aether trigger delete TRIGGER_ID
```

A schedule stops after 100 questions, unless you set another number with `--max-fires`, and after three failures in a row.

**Helpers.** A helper is a goldfish that answers one question and is gone. With the permission to start helpers, an agent can send them out by itself, and you can do it too:

```bash
aether agent delegate AGENT_ID 'What is the capital of France?' --token-budget 20000
```

**Teams.** Agents in a team write messages to each other on a board. Every member needs the permission for it, except the first one, which gets it when you create the team:

```bash
aether swarm create --name review --coordinator AGENT_ID
aether swarm join --swarm SWARM_ID --agent OTHER_AGENT_ID
aether cap grant OTHER_AGENT_ID --board SWARM_ID:rw
aether swarm read --swarm SWARM_ID
```

**Going back.** Save a point in a conversation, and return to it later. This changes what the agent remembers, not your files.

```bash
aether agent checkpoint AGENT_ID --label before-cleanup
aether agent rewind AGENT_ID CHECKPOINT_ID
```

To try something without touching the original, make a copy of the agent. It knows the conversation, but has only the permissions that you give it:

```bash
aether agent fork AGENT_ID --name copy --token-budget 200000 --infer-max-tokens 8000
```

## The log

```bash
# What one agent did. --json shows the details
aether --json audit query --agent AGENT_ID --limit 25

# Everything that AetherOS refused
aether audit query --event-type SandboxDenied

# Check that nobody changed the log
aether audit verify
```

| Type | What happened |
| :--- | :--- |
| `ToolExec` | An agent read or changed a file, or started a program |
| `NetRequest` | An agent visited a website |
| `SecretUsed` | An agent used a stored key |
| `CapGranted`, `CapRevoked` | You gave a permission or took one back |
| `SandboxDenied` | AetherOS refused something |
| `CliInference` | AetherOS ran the program of a subscription |

`aether audit checkpoint` puts a seal on the log as it is now. With a key file, nobody can forge that seal without having the file. Create it once, and name it each time you start AetherOS:

```bash
head -c 32 /dev/urandom > ~/.config/aetheros/audit.key
chmod 600 ~/.config/aetheros/audit.key
aetherd --audit-hmac-key ~/.config/aetheros/audit.key
```

## Backups and cleaning up

AetherOS keeps its data in `~/.local/state/aetheros`. This makes a copy and checks it:

```bash
aether daemon backup ~/aether-backup
aether daemon verify-backup ~/aether-backup
```

**A backup contains your stored keys in readable form.** Keep it as safe as the keys themselves.

To go back to a backup, stop AetherOS first. This replaces its current data:

```bash
aether daemon shutdown
aetherd --restore-from ~/aether-backup --force
```

If you use a key file for the log, name it here too, with `--audit-hmac-key`.

Agents that you removed with `aether agent kill` stay in the list until you clean up. The log stays as it is. Look at what would go first:

```bash
aether agent prune --dry-run
aether agent prune --older-than-ms 0
```

## See how AetherOS is doing

| What you want to know | Command |
| :--- | :--- |
| Can this computer run AetherOS? | `aether doctor` |
| Which AI models are connected, and did one fail? | `aether provider list` |
| Is everything working? | `aether daemon health` |
| What is it doing right now? | `aether events --follow` |
| Numbers for a monitoring system such as Prometheus | `aether daemon metrics --prometheus` |

If AetherOS runs in the background, `journalctl --user -u aetherd` shows its messages.
