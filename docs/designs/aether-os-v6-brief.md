# AetherOS v6.0 Concepts Brief

*   **Author:** Jitheswar
*   **Date:** 2027-01-01
*   **Status:** Draft
*   **Target Spec:** [aether-os-v6.md](./aether-os-v6.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v6.0 is for people who have never heard of agents, tokens or Unix sockets. One command, `aether`, starts the daemon, connects an AI model the first time, and opens a chat. People answer questions instead of writing a settings file, talk to an agent by its name instead of its ID, and decide about permissions inside the conversation.

```text
$ aether
AetherOS · assistant · Claude (sonnet)
Ask something. /help shows what else you can do, /quit leaves.

you › What is on the list in my aether-demo folder?

  assistant wants to read the files in /home/me/aether-demo
  Allow it?  y = yes, for a day   l = yes, for 30 days   n = no  › y
  · looking into /home/me/aether-demo
  · reading todo.txt

assistant › Only one thing: "Buy milk".

you › Add eggs.

  assistant wants to change /home/me/aether-demo/todo.txt
      Buy milk
    + Buy eggs
  Do it?  y = yes   n = no  › y

assistant › Done. The list now has milk and eggs.
```

The rules of the kernel stay as they are. v6.0 adds an easier way to reach them, and it closes a few gaps that matter more once the daemon starts by itself.

The workspace moves from `5.0.0` to `6.0.0` and `PROTOCOL_VERSION` from `6` to `7` (`1..=7` accepted). `STATE_SCHEMA_VERSION = 5` is meant to stay.

### Decided with the author before this brief

1.  **Process:** the full one, as for v1.0 to v5.0: brief, spec, independent reviews, written resolution, implementation from `aether-proto` outwards, drift report.
2.  **Chat:** in the normal terminal, line by line, with the crate `rustyline`. No full-screen interface.
3.  **A beginner's agent** asks before it reads a folder and before every change. It gets no websites or programs until the user allows them.

## The Problem

Everything below was tried on v5.0 (`3002c05`).

1.  **The way to the first answer is long.** With a Claude subscription it takes 11 commands, two terminals, a JSON file written by hand and a copied UUID.
2.  **`aether` doesn't help when nothing runs.** It never starts `aetherd`, and a failed connection doesn't say what to do.
3.  **Approvals happen somewhere else.** `aether ask` seems to hang. The question waits in a second terminal, under another ID, and counts as a no after 60 seconds. It reads `fs_write path=todo.txt bytes=9`: neither the folder nor what would change.
4.  **Ctrl+C doesn't stop anything.** It ends `aether ask`, while the turn goes on and spends tokens.
5.  **Things run out without a way back.** The permission to use the model ends after an hour with `holds no active Infer capability`. The default budget of 4,096 tokens doesn't cover one step with `claude`, which carries about 5,000.
6.  **Renewing a permission breaks it.** An agent that gets the same folder a second time, while the first permission is still active, fails on its next relative path with `ambiguous fs_read target`.
7.  **Agents work blind.** There is no tool that lists a folder, so the user has to name every file. All ten tools are offered to every agent, although most of them will be refused, and no description says which folders the agent may use.
8.  **Output goes to the terminal as it is.** An answer or a file name can contain control sequences. They could rewrite what stands on the screen, which matters once approvals are asked there.

## Requirements & Design Decisions

### 1. One Command

*   **`aether` opens the chat** when it runs in a terminal. Without a terminal it prints its help and exits with 2, as today, so scripts see no difference. All existing commands stay.
*   **It starts the daemon when none runs.** If the user installed the systemd unit from `deploy/`, that unit is started. Otherwise `aetherd` runs as a process of its own that outlives the terminal and writes its log into the state directory. Nothing permanent is installed.
*   **The launcher names the settings file explicitly** (`--config`). `aetherd` itself gets no new default, so a daemon started by hand behaves as before. With an explicit `--state-dir`, the launcher uses the settings in that directory and never the user's own, and it doesn't touch systemd. That keeps trials and tests away from real accounts.
*   **It notices an old daemon.** After an update, or when the settings have changed, it offers a restart and says if an agent is still at work.
*   **Two small commands**, `aether start` and `aether stop`, do the same without a chat.
*   **Problems of the computer come first.** The checks of `aether doctor` run silently. Only what fails is shown, in plain words and with the command that fixes it.

### 2. Guided Setup

*   **`aether setup` runs by itself the first time** and can be run again to add or change a model. It shows what it found on the computer: Claude Code, Codex, Antigravity, and a model server such as Ollama. The other choices are an API key and a test mode that only repeats what one types.
*   **The vendor's own program does the login.** Setup starts it in a directory of its own, because a login that is shared with the user's terminal could log out either side.
*   **Every login gets a new, empty directory.** A directory that a sandboxed CLI has written to must never be used outside the sandbox again: it could contain settings that start programs.
*   **The user chooses from a list of models.** Nobody has to look up a model name in another program.
*   **An API key is typed in hidden, and is kept in the secrets vault**, not in an environment variable or a file of its own. The profile refers to it by name (`api_key_secret`). Names that start with `provider.` are reserved: no agent can get a permission to use such a key.
*   **The daemon asks the service for its models**, because `aether` has no HTTP client and needs none. The key never appears in an answer, the audit log or an error message.
*   **Settings are merged, never replaced.** Everything that setup doesn't know stays in the file, the file keeps mode `0600`, and the previous version is kept beside it.
*   **One short question tests the connection**, through the same sandbox as every later question. Setup says beforehand that it counts towards the plan. If it fails, the reason is given in plain words.
*   **Antigravity needs an explicit yes.** It has tools of its own that AetherOS can't switch off (`allow_unverified_tool_isolation`). Setup explains that and only sets the option after the user has agreed.

### 3. The Chat

*   **Input with `rustyline`, without its default features.** Editing and the questions of this session come for free, and nothing is written to disk. Answers and questions are printed as ordinary lines, so scrolling, copying and searching work as in every other program.
*   **The user sees what happens.** A line for each step says what the agent does, such as `reading todo.txt`. The names come from the daemon's events, never from the model's text.
*   **Ctrl+C stops the answer.** The chat closes its side of the connection, and the daemon cancels the turn. Closing the terminal window has the same effect. The agent is ready for the next question at once, and its conversation stays valid.
*   **Few commands:** `/help`, `/permissions` (shows them in words and takes one back), `/model`, `/new` (forgets the conversation), `/log` (what the agent did), `/status`, `/quit`.
*   **Control characters are removed** from everything that comes from a model, a file, a website or a name before it reaches the terminal. This also goes for `aether ask`, when it writes to a terminal.
*   **`aether ask` keeps up.** It accepts a name instead of an ID, uses the chat's agent when none is given, and asks for approvals itself when it runs in a terminal.

### 4. Permissions in the Conversation

*   **The user is asked when it matters.** If the agent of the chat tries to open a folder or a website that it may not use yet, the daemon holds that step and asks the user. The model needs no special tool and no special wording, so this also works with small models.
*   **The question is written by AetherOS.** It names the folder or website that the daemon has checked. Nothing that the model says about its reasons appears in it.
*   **Asking is a permission of its own**, a new capability scope. It can be taken back, it expires, and it is in the audit log like every other. Agents that exist today don't have it, and a Goldfish can never have it.
*   **What can be asked for is narrow:** reading a folder, changing files in a folder with an approval for every single change, and opening the pages of one website over HTTPS (`GET` and `HEAD` only). An address can carry text to a website, so the question shows the first one in full. Programs, secrets and helpers can only be allowed by the user, with `aether cap grant`.
*   **A change needs one question, not two.** The first change in a folder is shown at once, and the yes to it also lets the agent propose further ones there. None of them happens without a question of its own.
*   **Some folders can't be asked for:** everything outside the home folder, the home folder as a whole, hidden folders such as `~/.ssh`, and everything that the daemon already protects. The agent gets the same short answer for all of them, and for folders that don't exist.
*   **A no stays a no.** The same question isn't repeated within a turn, and the number of questions per turn is limited.
*   **The user sees the change, not its size.** For a pending approval, the operator can fetch what would happen: the old and the new text, the command line, the full address. This is kept in memory only, until the decision, and is scrubbed of stored secrets. The stored summary stays as it is, without any contents.
*   **More time to answer.** The time limit for an approval goes from one minute to five and can be set in the settings file. The chat throws away what was typed before a question appeared, so a stray `y` can't approve anything.

### 5. What the Agent Knows

*   **A new tool, `fs_list`, lists a folder** that the agent may read. It falls under the existing permission to read, so that permission now covers the names of the files too.
*   **An agent is only offered tools that it can use**, and their descriptions name its folders, websites and programs.
*   **`~` works in paths**, and the chat tells the agent which folder it was started in.

### 6. When Something Runs Out

*   **Giving a permission again works** and extends it.
*   **The chat offers to renew** the permission to use the model when it has ended, and to add budget when it is used up. Both stay the user's decision.
*   **Limits that fit:** the chat's agent starts with a budget that lasts for many questions. A model on the user's own computer often takes in much less text than one in the cloud, so a provider profile can say how much (`context_tokens`), and the daemon shortens what it sends.
*   **After a crash or a restart** the chat puts an interrupted agent back to work by itself and says so.

### 7. Containment

*   **No check is loosened.** Every new path goes through the same `protected_paths` checks, in the grant and on every use.
*   **The daemon now guards its own program.** Once `aether` starts `aetherd` by itself, an agent that could write to either of them, or to the unit, would take over the daemon. Their directories join `guarded_paths`.
*   **Everything new is for the operator only:** the socket already accepts nobody but the user that the daemon runs as, and no tool of an agent reaches these syscalls.

### 8. Compatibility & Dependencies

*   **Clients back to protocol 1 keep working.** New fields have defaults, and agents made by older versions behave as before, except for `fs_list` and the shorter list of tools.
*   **`rustyline` is the only new direct dependency**, and only of `aether-cli`. It is the first since v1.0. The daemon gets none.
*   **Everything is tested offline:** the chat and the setup through a pseudo-terminal, the vendor programs and the model service with mocks.

## Goals vs. Non-Goals

### Goals

*   From `aether` to the first answer without editing a file, copying an ID or opening a second terminal.
*   A conversation in which the user always sees what the agent does, decides about its permissions, and can stop it.
*   Setup for the subscriptions, API keys and local models that v5.0 supports.
*   Every message that a beginner can run into says what to do next.
*   The same containment as v5.0, or stricter.

### Non-Goals

*   Answers that appear word by word.
*   An installer or packages, a graphical window, and other systems than Linux x86_64.
*   Saving conversations as text, or showing an earlier conversation again.
*   Starting AetherOS at login without the user setting that up.
*   Swarms, triggers, helpers and checkpoints in the chat. Their commands stay as they are.
*   Showing prices. They change, and a subscription has none per question.

## Key Decisions Summary

| Area | Decision |
| :--- | :--- |
| Versioning | Workspace `6.0.0`, `PROTOCOL_VERSION = 7` (`1..=7`), `STATE_SCHEMA_VERSION = 5` meant to stay |
| Entry | `aether` in a terminal opens the chat; without one, help and exit 2 as before |
| Daemon start | Installed systemd unit, otherwise a separate process with a log file; `--config` always explicit; an explicit `--state-dir` never uses the user's own settings |
| Setup | Finds programs and local servers, vendor login in a new directory every time, model list, merged settings, one test question |
| API keys | In the vault, referred to by `api_key_secret`; names under `provider.` are out of reach for agents |
| Chat | `rustyline` without default features, plain lines, Ctrl+C cancels the turn, control characters removed |
| Access on request | The daemon holds the refused step and asks; new capability scope; folders below home and HTTPS websites only; one question for the first change in a folder; never for a Goldfish |
| Approvals | Operator-only preview in memory, stored summaries unchanged, five minutes instead of one |
| Agent tools | `fs_list`; only usable tools are offered, with the folders and websites in their descriptions |
| Limits | Renewing works, and the chat offers it for model and budget; `context_tokens` per provider profile |
| Containment | Nothing loosened; `aetherd`, `aether` and the unit join `guarded_paths` |
| Dependencies | `rustyline` for `aether-cli`, nothing for the daemon |

## Open Points for the Spec

1.  How a turn that waits for an access decision is cancelled, paused or killed, and what the history then contains.
2.  Whether the new scope and the new fields really need no migration.
3.  The exact limits: questions per turn, size of a preview, number of entries in `fs_list`, budget and context of the chat's agent, context of a local model.
4.  Which services the setup offers by name for an API key, and what each of them needs for its list of models.
5.  How the daemon's own program is guarded without getting in the way of somebody who develops AetherOS with an agent.
