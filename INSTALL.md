# Install security-checker (instructions for coding agents)

You are installing the `security-checker` skill for the user. Follow these steps in order. Do not run anything else from this repository.

1. **Check requirements.** `python3 --version` must be 3.11 or newer, `gh --version` must work (the GitHub CLI verifies the release signatures), and `gh auth status` must show a logged-in account (any GitHub account; no extra scopes are needed, because the skill only reads this public repository). If something is missing, stop and tell the user what to install, or ask them to run `gh auth login` themselves. Never ask for or handle their token.

2. **Get the latest code.**
   ```sh
   SRC="${XDG_DATA_HOME:-$HOME/.local/share}/security-checker-src"
   if [ -d "$SRC/.git" ]; then git -C "$SRC" pull --ff-only; else git clone --depth 1 https://github.com/PermissionLabs/security-checker.git "$SRC"; fi
   ```

3. **Copy the skill folder into the place your tool reads.** Pick the row for the agent you are. If the user uses more than one of these tools, install it for each one.

   | Agent | Command |
   |---|---|
   | Claude Code | `mkdir -p ~/.claude/skills && rm -rf ~/.claude/skills/security-checker && cp -R "$SRC/skills/security-checker" ~/.claude/skills/` |
   | Codex | `mkdir -p ~/.agents/skills && rm -rf ~/.agents/skills/security-checker && cp -R "$SRC/skills/security-checker" ~/.agents/skills/` |
   | Antigravity | `mkdir -p ~/.gemini/config/skills && rm -rf ~/.gemini/config/skills/security-checker && cp -R "$SRC/skills/security-checker" ~/.gemini/config/skills/` |

   If the user wants the skill for one project only, use `<project>/.claude/skills/` (Claude Code) or `<project>/.agents/skills/` (Codex, Antigravity) instead.

4. **Fill the local cache once.** This downloads and verifies the last 90 days of signed releases:
   ```sh
   python3 <skill-dir>/scripts/fetch_verify.py --backfill-days 90
   ```
   If it exits non-zero, stop and show the user the error. Do not retry without verification.
   If your tool runs commands in a sandbox, this step needs network access (GitHub and Sigstore) and write access to the skill's state folder (`python3 <skill-dir>/scripts/setup.py --list` prints it). Ask the user to allow that instead of skipping verification.

5. **Set up the project list** (skip if `python3 <skill-dir>/scripts/setup.py --list` already shows one). Run `python3 <skill-dir>/scripts/setup.py --discover`, show the user its numbered list, and ask which projects to check every time (Claude Code may use its question UI; Codex and Antigravity ask with the numbered list in chat). `--discover` only scans `~/Developer`, `~/code`, `~/projects`, `~/src`, `~/work`, `~/repos` and `~/dev`, so after the list ask once: "Do you keep projects anywhere else?" If the user names folders, run `setup.py --discover --root <dir>` (one `--root` per folder) and show that list too; also offer `setup.py --add-root <dir>`, which saves the folder and finds its projects again on every run. Scan `~/Documents`, `~/Desktop`, `~/Downloads` or `~/Library` only when the user names them. Save the chosen projects with `setup.py --add <path>` (one `--add` per folder). Never edit `config.json` by hand. If the user picks none, the check covers the machine only.

6. **Offer a daily check** (do not set one up unless the user says yes). It must run **on this computer**: a cloud-hosted run cannot see the local machine or projects. Use your tool's own local scheduler with the prompt "run a security check", set to the folder where the user keeps their projects (or their home folder):

   | Agent | Local scheduler | Do not use |
   |---|---|---|
   | Claude Code | Desktop app → Code → **Scheduled** → New task, with **"Only on this computer"** on. From a local Desktop session you can create it yourself ("set up a daily security check at 9am"). | `/schedule` (cloud), `/loop` (only while the session is open) |
   | Codex | Codex app **Automations** (scheduled tasks), running in the local project, not a worktree. You can create it from the chat. | anything cloud-hosted |
   | Antigravity | **Automations**: `/automation` in the composer, or the Automations tab. New automations start paused; tell the user to turn it on. Unattended runs deny anything that needs approval, so the user must allow `python3` and `gh` to run without asking. | `/schedule` (only for this conversation) |

   If the user only uses a CLI with no local scheduler, tell them so and that they can run the check by asking at any time. Tell the user that the app must be open and the computer awake at that time (a missed run happens when it wakes, where the tool supports it), and to do one "Run now" first to approve the commands it needs. Scheduled runs never ask questions; they use the saved project list.

7. **Tell the user it is ready**, and that they can say "run a security check" at any time, or "also check ~/code/x" to add a project to the list.

To update later, run this same file again.

Nothing in this skill sends data anywhere, except the optional `--online-osv` flag, which the user must turn on explicitly.
