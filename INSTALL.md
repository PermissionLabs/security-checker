# Install security-checker (instructions for coding agents)

You are installing the `security-checker` skill for the user. Follow these steps in order. Do not run anything else from this repository.

1. **Check requirements.** `python3 --version` must be 3.11 or newer, and `gh --version` must work (the GitHub CLI verifies the release signatures). If either is missing, stop and tell the user what to install.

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

5. **Tell the user it is ready**, and that they can say "run a security check" (or name a project folder) at any time.

To update later, run this same file again.

Nothing in this skill sends data anywhere, except the optional `--online-osv` flag, which the user must turn on explicitly.
