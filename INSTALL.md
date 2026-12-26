# Install security-checker (instructions for coding agents)

You are installing the `security-checker` skill for the user. Follow these steps in order. Do not run anything else from this repository.

1. **Check requirements.** `python3 --version` must be 3.11 or newer, `gh --version` must work (the GitHub CLI verifies the release signatures), and `gh auth status` must show a logged-in account (any GitHub account; no extra scopes are needed, because the skill only reads this public repository). If something is missing, stop and tell the user what to install, or ask them to run `gh auth login` themselves. Never ask for or handle their token.

2. **Get the latest code.**
   ```sh
   SRC="${XDG_DATA_HOME:-$HOME/.local/share}/security-checker-src"
   if [ -d "$SRC/.git" ]; then git -C "$SRC" pull --ff-only; else git clone --depth 1 https://github.com/PermissionLabs/security-checker.git "$SRC"; fi
   ```

   Stop if the clone or pull fails. Keep the shell variables set through the preview and copy. If your tool starts a new shell, repeat the assignments first.

3. **Preview the folder copy.** Set `DEST` from the table. Repeat for each tool the user wants to update.

   | Agent | Destination |
   |---|---|
   | Claude Code | `DEST="$HOME/.claude/skills/security-checker"` |
   | Codex | `DEST="$HOME/.agents/skills/security-checker"` |
   | Antigravity | `DEST="$HOME/.gemini/config/skills/security-checker"` |

   For one project only, replace `$HOME` with its absolute directory and use the Claude Code row for Claude Code or the Codex row for Codex and Antigravity. Keep the quotes around paths with spaces.

   ```sh
   COPY="$SRC/scripts/copy_folder.py"
   FROM="$SRC/skills/security-checker"
   python3 "$COPY" "$FROM" "$DEST" --marker SKILL.md
   ```

   The preview writes nothing. Check the printed source and destination. Updates also show the backup parent. Use separate absolute paths without `..`, symlinks or special files. The source and any existing destination must each contain a regular `SKILL.md`. If the paths are wrong or a check fails, stop and correct the paths. On macOS or Linux, use `pwd -P` to confirm the physical directory if a parent is a link. Never clear a folder to make the check pass.

   **Apply the copy** only after a successful preview. Pause other writers during the copy. The destination and the directory above `skills/` must be on the same filesystem.

   ```sh
   python3 "$COPY" "$FROM" "$DEST" --marker SKILL.md --apply
   ```

   The helper stages a fresh copy first. On updates it moves the entire old folder, including hidden files and local edits, to a unique backup beside `skills/` (for example, `$HOME/.agents/.backup-<id>/security-checker`). Save the printed `Backup` path. Local edits stay in the backup and are not merged into the new copy. Each retry keeps earlier backups. Project backups may appear as untracked files. Keep them out of commits. Once step 4 succeeds and local edits have been recovered, the user can remove obsolete backups individually.

   **On failure, stop.** A failed staging copy leaves the old folder in place. If the final rename fails and the destination is absent, the helper tries to restore the old folder. After an interruption, check both paths before retrying. If an unexpected folder appeared, inspect it before proceeding.

   **To restore a missing folder or undo an update**, set `FROM` to the exact saved backup path. Keep `DEST` and `COPY` unchanged. Repeat only the two `python3` lines above, first the preview and then the copy. This keeps the backup and saves any current version separately. A folder restore does not restore separate state or replace the verification in step 4.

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
