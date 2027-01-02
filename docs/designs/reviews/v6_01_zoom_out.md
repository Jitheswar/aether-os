# AetherOS v6.0 Goldfish Review — Stage 1: Zoom Out

*   **Author:** Independent reviewer
*   **Date:** 2027-01-01
*   **Status:** Complete. 24 findings are open: 3 🔴 Blocker, 16 🟡 Major, 5 🟢 Nit
*   **Target:** [aether-os-v6.md](../aether-os-v6.md), the draft of version 6.0, read together with [its brief](../aether-os-v6-brief.md) and the code at `3002c05`

## Overall Verdict

**Needs rework.** The division of work can stay: the kernel decides what may be asked, the daemon holds the step, the client asks. But as written, a yes can delete most of a file (finding 1), a yes to a website lets data out that nobody sees (finding 2), and a failed test in setup destroys the key that worked before (finding 3). These three have to change in the spec, not only in the code.

**Containment.** An agent still reaches everything through capabilities of the existing kinds, and the sandboxes stay as they are. Only finding 12 lets an existing permission do more than in v5.0. The other weak points come from who gives the permissions now.

**The assumption of v5.0 that stops being true.** Until now, whoever gave a permission had picked a narrow folder or host for one task and knew what follows from it. In v6.0 the model picks, and a beginner answers. Findings 1, 2, 8, 9 and 10 come from there.

**How to read this.** "Line 606" or a bare number in brackets is a line of the spec. "Tried" means that I ran it with the v5.0 binaries, `--provider deterministic` and a state directory under `/tmp`. A † marks general knowledge that I couldn't check without a network. Code references leave out `crates/<crate>/src/`, unless the file name exists more than once.

---

## Findings

### 🔴 Blocker

#### 1. A yes to a change in a long file deletes the rest of that file
- **Affected Scope:** CUJ 39; line 103; §5A (455); §8D (604, 606); §13A (779); §13C (820, 821)
- **Problem:** The agent changes a file by writing all of it again (779). But the daemon cuts what the agent reads, and the model may write even less than it gets:

    | | Chat agent, 32,000 tokens of context | Ollama, `context_tokens` 4,096 |
    | :--- | :--- | :--- |
    | The most that it gets of a file | ≈ 56,000 characters | ≈ 5,400 characters |
    | The most that it can write | ≈ 32,000 characters | ≈ 4,100 characters |

    These are estimates with 4 characters per token, from `vcm.rs:541-544` and lines 604 and 606. `FileStamp` (§5C) doesn't help, because nobody else has changed the file.
- **Scenario:** `notes.txt` has 2,000 lines, 120,000 bytes. Tried with the limits of the chat agent: the model gets it up to line 933, followed by `... [truncated]`. Asked to add a line, it writes back those 933 lines and the new one. The old text is over 64 KiB, so the question says "TOO LONG TO SHOW (120000 bytes)" and offers `y`. After that, 1,067 lines are gone, and there is no copy (103). `claude` can give such a long answer, because its limit is only a hint (`cli_provider.rs:570`). With an API key, the answer is cut off instead, its JSON can't be read (`openai.rs:193-198`), and "Ask again" (853) leads to the same result every time. In shorter files, a model that abbreviates ("the rest stays the same") does the same damage, and the removed lines can lie behind the first 60 that are shown.
- **Recommendation:**
    1. Take "changes to parts of a file" out of Future Improvements (925). `fs_write` accepts `replace: {old, new}`, the daemon reads the file itself, and `old` must occur exactly once. Long files can then be changed at all, and the preview stays short.
    2. Replace a whole existing file only if the agent has read exactly this version without a cut. The daemon remembers its `FileStamp` per agent, in memory.
    3. Offer no `y` when the old or the new text isn't shown.
    4. Say in words what disappears: "This removes 1,067 of 2,000 lines."
    5. Say that there is no way back, or offer `/undo` for the last change. The preview has the old text already.

#### 2. A yes to a website opens a way out that the user doesn't see
- **Affected Scope:** CUJ 40; §3B (347); §4B (408); §5A (448); §13B (792); §13C (808–811); Risks (885); invariants 3 and 4
- **Problem:** The question shows one address. Two ways lead past it.
    - *Headers.* `http_fetch` has a parameter `headers` that the model fills in (`tools.rs:106-109`, `1507-1521`). Only `Host` and the headers that control the connection are dropped (`net.rs:398-412`, `449-467`). Line 408 rules out a body and `auth_secret`, but not `headers`, and `Access { first }` has no place to show them. The `NetRequest` audit entry doesn't contain them either (`tools.rs:608-622`). So even the approved request can carry text from a file.
    - *Every later address.* The yes grants `Net` without `require_approval` (347). For a day, or for 30, the agent opens any address of this host without a question, and the chat prints "opened example.org" (792) without the address.
- **Scenario:** A file in `~/Downloads` contains instructions for the agent. It first opens `https://recipes.example/cake`, and the user says yes to this harmless address. Then it opens `https://recipes.example/?d=<text of the tax file>`. Nobody is asked, and the screen shows the same line as before. Line 885 accepts the risk because the question shows the first address, but it is the attacker who chooses which one comes first.
- **Recommendation:** Grant `Net` with `require_approval`, as for changes. The preview for that exists (`SendRequest`, 451) and shows the method, the address and the headers. `y` then means this one address. A separate choice opens the rest: "a = every page of example.org for a day, without showing you the addresses". Refuse `headers` for an agent that holds `RequestAccess`. Print the full address in the activity line and in `/log`. This changes line 98 of the brief too.

#### 3. After a failed test, the way back destroys the key that worked
- **Affected Scope:** CUJ 37 (126); §12E (758, 760); §12F (767); invariant 9; Risks (890)
- **Problem:**
    - The name of the key is fixed: `provider.<profile>` (126). `SecretSet` overwrites (`secret_rpc.rs:33-43`), and no request returns a value (`syscall.rs:398-405`). So "the earlier secret is kept until then" (767) can't be built as written. And if step 5 fails, "removed again" (760) removes the only key, while the settings still name it.
    - A second attempt in the same run of setup replaces `config.json.previous` (758) with the first attempt, which had failed.
    - The first time, there is no `config.json.previous`. The file with the profile that doesn't work stays, and because it has `providers`, setup doesn't open by itself any more (703).
- **Scenario:** OpenAI works. The user enters the key of a second account, which has no credit. The list of models arrives, the test question fails (†), and they choose to go back. The restored settings name `provider.openai`, which now holds the useless key. OpenAI shows a key only once, when it is created (†).
- **Recommendation:** Give every key a name of its own (`provider.openai-<8 hex digits>`), and delete the old one only after the test has worked. Keep the original settings in memory for the whole run of setup, and write `.previous` once. If there was no file before, leaving removes the new one. Add to CUJ 37 that the earlier key still works after a failed test.

---

### 🟡 Major

#### 4. An update of Claude Code locks the user out, also out of setup
- **Affected Scope:** §8A (578); §11 (687, 695); §12B (720); §12D (746); §13E (854)
- **Problem:** `discover_binaries` returns the path behind all links (`discover.rs:185`, `203`), and setup saves that one. Claude Code's own installer puts every version into a file of its own, keeps a link to the current one, and removes old versions when it updates itself (†; the test in `daemon/mod.rs:1101-1131` uses such a layout). Then the saved path is gone. A CLI profile whose program or login directory is missing is an `InvalidConfig` (`cli_provider.rs:1149-1176`), and `aetherd` doesn't start (`e2e_os.rs:8841`), even if another profile is the default (`providers.rs:352-364`).
- **Scenario:** One morning, `aether` shows the end of a log: "CLI profile 'claude' binary validation failed". `aether setup` starts the daemon first (687), so it shows the same. `aether doctor`, which line 854 recommends, looks only at the sandbox and the daemon and says `OK: true` (`aether-cli/src/main.rs:1910-1913`). What is left is editing the JSON file by hand.
- **Recommendation:** Save the link, not its target. The daemon resolves it before each run anyway (`cli_bwrap.rs:259`) and guards every link on the way (`daemon/mod.rs:371-400`). Treat a missing program or login directory like a missing key (578): the daemon starts, the profile fails with `spawn_error`, and its path stays guarded. If `aetherd` refuses the settings for another reason, `aether setup` shows it and offers to put the file aside. Text for line 854: "Claude Code isn't where it was. Run `aether setup`."

#### 5. After a crash, or after two long files in one step, every further question fails
- **Affected Scope:** CUJ 43 (166); §6B (508–517); §8D (605, 606); §13D (838); invariant 6
- **Problem:** Every tool call needs a reply in the history (AGENTS.md, "Turns"). `finish_cancelled` sees to that for cancelled turns only. Two other ends leave a call without one:
    - *A crash or a power cut.* Tried: `kill -9` while an approval was open, a new start, `agent resume`, the next question. The history then reads: user, assistant with a call, user, assistant. At the start, the daemon changes nothing but the state (`state.rs:529-552`), and `ResumeAgent` does the same (`protocol.rs:995-1012`). After an orderly shutdown, the reply is there.
    - *Long files read together.* One reply may fill half of the space for the history (`vcm.rs:541-544`), and the calls of one step can't push each other out (`vcm.rs:548-562`, test at `1771-1785`). For the chat agent, the second file of about 56,000 characters in one step fails, or the third of about 37,000. The error ends the turn on the spot (`ask.rs:1043-1056`) and leaves the calls open. With `context_tokens`, it happens by design ("the turn ends with an error", 605): two replies of `room / 2` are too much already.
- **Scenario:** "Summarize the files in ~/notes." With `fs_list`, the model knows their names and may ask for five at once. The user reads something like "That didn't work: page too large: 13990 tokens exceeds available 13940". From then on, a service such as OpenAI refuses every request, because a call has no reply (†). The user reads "The model couldn't answer" (855). Only `/new` helps, and nothing says so.
- **Recommendation:** Close open calls with one function, used by `finish_cancelled`, by every exit of a turn with an error, and for `Interrupted` agents at the start. Limit the reply of a tool also to what the step has left. If that is almost nothing, reply "Too long to read together with the others. Read this file by itself." Add both cases to the tests of CUJ 41 and 43.

#### 6. Ollama with its default settings ends in dead ends
- **Affected Scope:** CUJ 37 (129); Limits (68, 69); §8D (604); §8E (617–622); §12B (712–721); §13E (850–855)
- **Problem:** In the order in which a beginner meets them:
    1. Setup asks how much text the model takes in (129). A beginner can't know that, and the spec has neither the wording nor a default. The number on the model's page is the wrong answer: Ollama's server takes in 4,096 tokens unless it is set up differently, and silently drops the beginning (†), which is where the system prompt and the tools are.
    2. If no model has been downloaded, the list is empty. The spec doesn't say what happens then.
    3. If a model can't use tools, Ollama answers with a 400 that names the model (†). By line 618, the user reads that Ollama doesn't offer this model to them.
    4. If a model thinks before it answers, a quarter of 4,096 tokens is used up quickly. The user reads "choose a lower effort or raise max_tokens_per_turn" (`ask.rs:772-778`), and the chat has no command for either.
    5. On a slow computer, every attempt ends after 120 s and is repeated up to three times (`openai.rs:21`, `27`, `372-383`). After eight minutes, the chat asks "Is Ollama running?" (852).
    6. The smallest `context_tokens`, 2,048 (69), can be exceeded before the first word: a quarter for the answer and at least a quarter for the messages leave 1,024 tokens, and four tools with descriptions of 1,000 bytes (68) take about 1,360.
- **Recommendation:** Don't ask. Take 4,096, say so, and explain in the guide how to raise it in both programs. Make 4,096 the minimum. For an empty list, show `ollama pull` with one recommended model. Add a class for models that can't use tools: "*gemma3* can't open files. Choose another model with `/model`." For a server on this computer, allow ten minutes, don't repeat after a timeout, and say "On this computer, an answer can take minutes." For a model that thinks, set the lowest effort that it knows, or give the answer half of the context.

#### 7. The most likely failures have no next step
- **Affected Scope:** Goals (93); §13D (838–840); §13E (845–857); §13F; brief 137
- **Problem:** The table in §13E covers failures of the provider. For the rest, the user gets "That didn't work: " with the daemon's own words (857), or nothing:

    | What happens | What the user reads |
    | :--- | :--- |
    | They paste a long text, such as the contents of a PDF | Tried with 120,000 characters: `page too large: 30007 tokens exceeds available 28155`. By then the model had been asked, and 60,139 tokens were charged, half of them for the echo |
    | The 16 steps are used up | Not specified. `MaxStepsReached` comes without an answer (`ask.rs:1247-1253`) |
    | The OpenAI account has no credit (†: 429) | "The limit of your plan … is used up for now. Try again later" (850). Waiting doesn't help |
    | The budget is used up | A question without a wording (838), about tokens |
    | `aether ask` when a permission or the budget has run out, or after a crash | Messages such as `agent … not ready (state: Interrupted)` (`aether-kernel/src/lib.rs:66`), because the renewals belong to `chat.rs` |

    With a subscription, the budget isn't a rare case. A step with `claude` carries about 5,000 tokens (GUIDE.md:59) and up to 28,000 of conversation, so 500,000 tokens last for 15 to 100 steps. The answer that exceeds the budget has used the plan already, but it is thrown away (`ask.rs:758-769`), and after the yes the question is asked again (840).
- **Recommendation:** Extend the table to every `AskOutcome` and every error code of `Ask`, with a sentence and a next step each, and let a test fail if one is missing. Check the length of a question before the model is asked. After 16 steps: "I've stopped after 16 steps. Go on?" Give missing credit a class of its own. Offer more budget before a question when less than a tenth is left, in words that don't need "tokens". Put the renewals into `turn.rs`.

#### 8. Nobody says that what the agent reads goes to an AI company
- **Affected Scope:** §12B (709–718); §13C (804); §13D (832); §13E (852)
- **Problem:** The README says it: "With an online service, it leaves your computer" (README.md:344). Setup and the chat don't, and they are all that this reader sees. "assistant wants to read the files in ~/Documents" sounds as if the files stayed here.
- **Scenario:** Somebody uses Ollama because their files "aren't sent to an AI company this way" (README.md:254). For a harder question, they choose Claude with `/model`. The whole conversation goes along, with every file that was read before. The chat can't even warn them, because `ProviderProfileInfo` doesn't say where a model runs (`types.rs:629-649`). Line 852 needs to know that too ("For a server on this computer").
- **Recommendation:** Add `on_this_computer: bool` to `ProviderProfileInfo`. Every choice in setup says where the text goes. The question for a folder ends with "What it reads is sent to Anthropic." When `/model` goes from this computer to a service, the chat first offers to start a new conversation.

#### 9. The smallest yes is a whole folder tree for a day, and nothing takes it back
- **Affected Scope:** Limits (64); §4B (405); §13C (804, 805); §13D (833)
- **Problem:** That the unit is a folder has been decided. The rest hasn't. The question doesn't name the file that the agent wants, although the preview has it (`Access { first }`, 271–272). The shortest yes lasts a day, while a permission in v5.0 lasts an hour unless the operator says otherwise (`cap.rs:10`). `/new` keeps all permissions (833).
- **Scenario:** "Who is my landlord, according to ~/Documents/rental.txt?" The only yes there is opens everything in `~/Documents` for a day. With a few answers "for 30 days", this one agent holds most of the home folder, several websites and the memory of all conversations, and every text that it reads can try to make use of that (finding 2).
- **Recommendation:** Ask "assistant wants to read ~/Documents/rental.txt. For that, it needs the folder ~/Documents with everything in it." Let `y` last until `/new`, and a day at most. `/new` lists what is still open and asks whether to keep it.

#### 10. Hidden files below an allowed folder can be read without a question
- **Affected Scope:** §3B (345); §7C (552–566); Risks (884)
- **Problem:** Only the folder that the agent asks for is checked for a leading dot. Everything below an allowed folder is covered (`cap.rs:1183`). Tried: with `FsRead` on a folder, `fs_read` of `app/.env` in it returns the password without a question. §7C doesn't say that `fs_list` leaves out such names, so it even points to them. Line 884, "Hidden folders, where keys and logins are, can't be asked for at all", is therefore not the whole truth: after a yes to `~/projects`, the agent can read `~/projects/app/.env` and `~/projects/app/.git/config`. Programs from Ubuntu's snap store keep their profiles in `~/snap` (†), which isn't hidden and can be asked for.
- **Recommendation:** For an agent that holds `RequestAccess`, a path with a hidden part below the root is a wish of its own. The question names the file and says that such files often contain passwords. `fs_list` says "and 3 hidden entries" without their names. Treat `~/snap` as hidden.

#### 11. A no to a change isn't remembered, and changes aren't counted
- **Affected Scope:** brief 101; Limits (63); §4C (414, 421); Risks (884)
- **Problem:** `TurnAccess` knows only access questions. After the first yes in a folder, every further change is an ordinary approval, and a no to it is just an error for the model (`tools.rs:1184-1189`). The model can propose the same change again at once, in up to 16 steps with several calls each, until the user gives in. The brief and line 884 ("the count per turn is limited, a no lasts for the turn") promise the opposite.
- **Recommendation:** Let `TurnAccess` count and remember every approval of the turn by tool and `args_sha256`, with a limit of its own for changes. It would be simpler still to leave no `FsWrite` behind: a yes grants it, writes, and revokes it, because `RequestAccess` is enough to propose the next change. Then the chat agent knows one kind of question, and the flag of line 421 isn't needed. Either way, counting decides what may be asked, so it belongs in the kernel, as a plain struct that `plan_access` gets ("Decide in the kernel, act in the daemon", AGENTS.md).

#### 12. A changed program stays a program, and nobody is told
- **Affected Scope:** CUJ 39 (144); §5C (478); §1 (210–216); invariants 1 and 12
- **Problem:** Tried: in v5.0, `fs_write` over a script with mode 755 leaves it with 600, so it no longer runs. That may be an accident, but it keeps agents from putting their own text into something that runs outside the sandbox. §5C keeps the bits for *all* writes, also for agents made with v5.0 that write without any question. Such an agent can now replace an existing `.git/hooks/pre-commit`, and the next `git commit` runs it with the user's rights. The list of changes for existing setups doesn't mention this, and the question in the chat doesn't say that the file is a program.
- **Recommendation:** Keep the execute bits only if a person has seen the change (`expected` is given), otherwise `mode & 0o666`. Add `executable: bool` to `ChangeFile`, and say "This file is a program. It runs with all your rights." Add the new behaviour to §1.

#### 13. A file directly in the home folder is a dead end, and the agent can't know which folders exist
- **Affected Scope:** §4B (405, 406); §4D (434, 438); §13B (784, 796); brief 58
- **Problem:** "What's in ~/list.txt?" would need the home folder itself, so no question comes. The chat says that the file has to be moved (796). The model has read "This path doesn't exist, or you can't ask for it" (434) and may well say that there is no such file. `fs_list` of the home folder is refused in the same way. So the agent has to guess `~/Documents`, which is `~/Dokumente` on a German desktop, reads the same sentence, and again no question comes. That is problem 7 of the brief, one level higher.
- **Recommendation:** `Outside`, `WholeArea` and `Hidden` follow from the path alone, so telling the model the truth about them gives nothing away. Give each a sentence of its own, and keep the shared one for `Protected`, links and missing folders. Name the standard folders in the first line of a session (784), in the language of the computer (`~/.config/user-dirs.dirs`). Add `/read <file>`: the user hands over one text file, and the agent needs no permission at all. That fits many first questions, and gives away less than a folder for a day.

#### 14. PDF, Word and many websites: a permission for nothing
- **Affected Scope:** line 100; §4C; §13A (779); §13B (789)
- **Problem:** Much of what people keep in `~/Documents` is PDF or Word. The order is: a question for the whole folder, a yes, and then an error. Tried: the model gets `file is not valid UTF-8: invalid utf-8 sequence of 1 bytes from index 10` and has to make sense of it. "The README says so" (100) doesn't reach somebody who has just typed `aether`. Websites can end the same way. The model gets raw HTML as JSON (`net.rs:852`, `tools.rs:1690-1698`), cut to about 56,000 characters, or 5,400 with Ollama, and in many pages the text starts later than that (†). If `example.org` sends its visitors to `www.example.org`, the page is refused after the yes (`net.rs:746-752`), and a second question follows for what looks like the same site.
- **Recommendation:** Say "plain text only" in the prompt and in the description of `fs_read`. Refuse known endings (`.pdf`, `.docx`, `.odt`, pictures) *before* the question, with a sentence in the chat: "AetherOS can't read PDF files yet. Open it, copy the text and paste it here." Turn HTML into text before it is cut. Ask for a host together with its `www.` twin.

#### 15. Nobody notices that the settings have changed
- **Affected Scope:** brief 68; §11 (689); §12A (703); §12F (764)
- **Problem:** The brief promises to offer a restart "when the settings have changed". §11 compares only the version and the protocol.
- **Scenario:** An agent is busy in another window, so setup asks before the restart (764), and the user says no. The file now names Claude, while the daemon still runs the test mode. The next `aether` doesn't open setup, because the file has `providers` (703). The chat repeats what they type, and nothing says why.
- **Recommendation:** `DaemonStatus` returns the SHA-256 of the settings file that the daemon has read, next to `config_path`. If the file on the disk differs, the launcher offers the restart.

#### 16. Isolated mode isn't isolated
- **Affected Scope:** invariant 10 (55); §10B (658); §12D (745, 750); brief 67
- **Problem:** `AETHER_CONFIG` comes before `<state dir>/config.json`. The guide offers this variable as one of two ways to name the settings (GUIDE.md:18). Where it is set, `aether --state-dir /tmp/x` uses the real accounts, and `aether --state-dir /tmp/x setup` writes to the real file. The brief says "never the user's own". `~/.aether-logins` is shared by all modes as well: if a trial starts from a copy of the real settings, step 6 of §12D deletes the login directory that the normal daemon still uses.
- **Recommendation:** In isolated mode, use only `<state dir>/config.json`, and say so if `AETHER_CONFIG` is set. Keep the login directories beside the state directory (`<state dir>.logins`, because inside is refused, `cli_provider.rs:457-463`), guard that directory, and delete only there.

#### 17. On Ubuntu, the first screen leads to the README, and again after every restart
- **Affected Scope:** §11 (690); brief 70; README.md:395–399
- **Problem:** The brief wants "the command that fixes it", but on Ubuntu a beginner is sent to a document. The command there works "until the next restart, for every program on your computer", so the message is back the next morning, and until then a protection of the whole computer is off. A `bwrap` that is too old looks the same as blocked namespaces: its version is read but never judged, and the trial run just fails (`bwrap.rs:197-217`, `269-296`; the option `--disable-userns`, `bwrap.rs:137`, needs 0.8). Ubuntu 22.04 has 0.6 (†), and there the advice about namespaces changes nothing. Linux Mint or Manjaro have an `ID` of their own in `/etc/os-release` (†), so they get no command.
- **Recommendation:** Judge the version first ("bubblewrap 0.6 is too old"). Use `ID_LIKE` as well as `ID`. For Ubuntu, ship an AppArmor profile for `/usr/bin/bwrap` alone, and show the commands that install it. Somebody has to test that on Ubuntu first; I couldn't.

#### 18. Setup asks what its reader can't answer
- **Affected Scope:** §12B (709–722); §12C (728, 739); brief 77
- **Problem:**
    - Somebody who uses Claude in the browser has a subscription, but no `claude` on the computer. The list then has no line for them. "Not found: …" (717) doesn't say that this program is the way to use a subscription, or where to get it. Only the README has the link (README.md:79). They take "API key … Anthropic" and pay a second time, because a key is billed separately (†).
    - `sonnet`, `opus`, `fable` and `haiku`, or the 15 newest names of a service, come without a word about the difference and without a recommendation. Some of the newest can't chat and still pass the filter of line 739, such as `sora-2` (†).
    - Somebody who has nothing at all isn't told that Ollama costs nothing, because a server that isn't found isn't mentioned.
- **Recommendation:** Always show every way, and what it needs: "Claude subscription: needs the program Claude Code, which isn't installed. Get it at …", "API key: costs money for each question, even if you have a subscription", "Ollama: free, runs on this computer. Get it at …". Mark one model as recommended, and give each Claude model half a sentence.

#### 19. An answer can imitate AetherOS
- **Affected Scope:** CUJ 45 (175); invariants 3 and 11; §13B (799)
- **Problem:** Only the lines of a change are protected from looking like a question. An answer goes through `clean`, which keeps line breaks and spaces. So a website or a file can have the model print "The login for Claude has ended. Type your API key:" and a `›` below it. What the user types next goes to the model and into the history on the disk, and from there it can go to a website (finding 2).
- **Recommendation:** Print every line of an answer with a mark at the edge, and break it to the width of the terminal, as §13C does for changes. Lines of AetherOS never have that mark. `/help` says that AetherOS never asks for a key or a password in the chat.

---

### 🟢 Nit

#### 20. The exception for `RequestAccess.below` is wider than it has to be
- **Affected Scope:** §3A (320)
- **Problem:** `below` becomes the only path of a capability that isn't checked against the protected paths. AGENTS.md ("No capability may overlap the state directory …") and ARCHITECTURE.md:115 know no exception. It is needed for one value only, the home folder, which the daemon knows (`home_dir`, 545).
- **Recommendation:** Skip the check only if `below` is `home_dir`, and name the exception in both documents.

#### 21. The test mode doesn't say that it is one
- **Affected Scope:** §12B (715); §13B (784)
- **Problem:** Tried: the first answer reads `deterministic:echo:(The chat was opened in the folder ~/aether-demo.)`, followed by the question. Somebody without an AI model sees this first.
- **Recommendation:** Open the chat with "Test mode: no AI, it only repeats what you type. `/model` connects one." Leave out the added line for this profile.

#### 22. Small gaps in the launcher and the login
- **Affected Scope:** §11 (689, 694, 695); §12D (746); §12E (757); §13D (835); §13E (855); Risks (888)
- **Problem and recommendation:**
    - The spec doesn't say which folder and environment `aetherd` gets (694). As written, it keeps those of the first terminal for days: a drive that can't be removed, and `AETHER_*` variables or proxies of one window. Start it in `/` with a short list of variables.
    - If only `aether` was updated, `aetherd` is still older after the restart, and the question (689) comes back at every start. Ask `aetherd --version` first.
    - Under systemd there is no `aetherd.log`, but lines 695, 835 and 855 point to it. Name `journalctl --user -u aetherd` there.
    - `--check-config` runs with the variables of the terminal (757). If a profile has an `api_key_env` that only the service's `env` file sets, it refuses good settings (`config.rs:161-179`). Make that a warning, as for a missing provider key (626).
    - The vendor's login runs in the folder where `aether` was started (746). An agent may have written there, and such programs can read settings from the current folder (†). Run it in the new login directory.
    - "It belongs to the user's session and ends with it" (888) isn't true everywhere: a process with `setsid` outlives the logout unless logind is told to end it (†).

#### 23. The reason against storing previews isn't true
- **Affected Scope:** Alternatives (901)
- **Problem:** "Contents of the user's files would end up in backups" happens already, because what the agent reads becomes a page of its history. Tried: after one `fs_read`, the text is in `state.db` and in the copy that `aether daemon backup` makes. Pages that no longer fit go to `semfs.db` (`ask.rs:52-71`).
- **Recommendation:** Give the real reason (no second copy, shorter life). Tell the user that a conversation stays on the disk, with everything that was read, until `/new`.

#### 24. Two windows at once
- **Affected Scope:** CUJ 46 (178); §13A (773); §13D (833, 838)
- **Problem:** Two first starts at the same moment can both find no `assistant` and create one each (tried: v5.0 accepts two agents with one name). From then on, `aether` only reports both IDs (178). An agent of this name from v5.0 becomes the chat's agent with all that it may do, and `/new` fails because it has no `chat-start`. While the first window is busy, the second says so (838), but not whether its question waits or is lost, and `/new` there ends with `cannot rewind agent in state Inferring` (`vcm_rpc.rs:204-208`).
- **Recommendation:** Of two agents, take the older one that has `chat-start`. Use an agent without it only after a question. Let the second window say that its question waits for the other answer, and treat `/new` the same way.

---

## Where the Walk-Throughs Stop

| First start with | What stops a beginner | Finding |
| :--- | :--- | :--- |
| A Claude subscription | `claude` isn't installed; four model names; after an update of Claude Code | 18, 4 |
| An OpenAI key | A list of names; an account without credit; a second key | 18, 7, 3 |
| Ollama, default settings | The question about the amount of text; models without tools; thinking; a slow computer | 6 |
| Nothing (test mode) | The answer looks like an error | 21 |
| No bubblewrap | Ubuntu, old versions and related systems. Arch, Debian and Fedora: nothing found | 17 |

| In the first week | What stops a beginner | Finding |
| :--- | :--- | :--- |
| A file in the home folder | No question, two contradicting explanations | 13 |
| A file in `~/Documents` | Everything in it for a day, and nobody says where the text goes | 9, 8 |
| A PDF | A permission for nothing; pasting a long text instead fails too | 14, 7 |
| Several files at once | The conversation breaks | 5 |
| A new folder | Nothing found | |
| A change that the user regrets | No way back, and it may have removed more than was shown | 1 |
| A website | Later addresses are invisible; raw HTML | 2, 14 |
| A used-up budget | A question about tokens; `aether ask` doesn't ask at all | 7 |
| A restart of the computer | After a power cut during an answer; on Ubuntu every time | 5, 17 |
| An update | Of Claude Code; of `aether` alone | 4, 22 |
| A second window | The same name twice; what happens to the question | 24 |
| Another model | The conversation goes along; file and daemon differ | 8, 15 |

| Problem in the brief | Solved by the spec? | Finding |
| :--- | :--- | :--- |
| 1. The long way | Yes, for those who have what setup finds | 6, 17, 18 |
| 2. No help when nothing runs | Yes, unless the settings stop the daemon | 4, 15 |
| 3. Approvals somewhere else | Yes | |
| 4. Ctrl+C | Yes | |
| 5. Things run out | In the chat, not in `aether ask` | 7 |
| 6. Renewing breaks | Yes | |
| 7. Agents work blind | Below the folders of the home folder, not in it | 13 |
| 8. Output as it is | Control characters yes, imitation no | 19 |
