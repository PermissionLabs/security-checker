# Install security-checker (instructions for coding agents)

You are installing the `security-checker` skill for the user. Follow these steps in order. Do not run anything else from this repository.

1. **Check requirements before cloning or updating.**
   ```sh
   python3 --version
   git --version
   gh --version
   gh attestation verify --help
   gh auth status --hostname github.com
   ```

   Stop unless `python3` is 3.11 or newer, Git is available and the GitHub CLI (`gh`) supports `attestation verify --signer-workflow` and is signed in to github.com. Any GitHub account works for this public repository. The user can install missing tools or run `gh auth login` themselves. Never ask for a token.

2. **Get the latest code.**
   ```sh
   SRC="${XDG_DATA_HOME:-$HOME/.local/share}/security-checker-src"
   if [ -d "$SRC/.git" ]; then git -C "$SRC" pull --ff-only; else git clone --depth 1 https://github.com/PermissionLabs/security-checker.git "$SRC"; fi
   ```

   Stop if the clone or pull fails. Keep the variables in the same shell through setup. In a new shell, repeat the assignments first.

3. **Preview the folder copy.** Set `DEST` from the table. Repeat for each tool the user wants to update.

   | Agent | Destination |
   |---|---|
   | Claude Code | `DEST="$HOME/.claude/skills/security-checker"` |
   | Codex | `DEST="$HOME/.agents/skills/security-checker"` |
   | Antigravity | `DEST="$HOME/.gemini/config/skills/security-checker"` |

   For one project only, replace `$HOME` with its absolute directory and use the Claude Code row for Claude Code or the Codex row for Codex and Antigravity. Keep the quotes around paths with spaces.

   Use separate absolute paths without `..`. For linked parents, run `pwd -P` inside the nearest existing directory and rebuild `SRC` or `DEST` from that physical path. The helper rejects links and special files. Each existing tree must have a regular `SKILL.md` at its root.

   ```sh
   COPY="$SRC/scripts/copy_folder.py"
   FROM="$SRC/skills/security-checker"
   git -C "$SRC" status --short --ignored --untracked-files=all -- skills/security-checker
   VERSION=$(git -C "$SRC" rev-parse HEAD)
   python3 "$COPY" "$FROM" "$DEST" --marker SKILL.md
   ```

   The preview writes nothing. Stop on any error, unexpected paths or any output from `git status`. Even ignored and untracked files would be copied. The parent of `skills/` holds staging and backup folders and must share a filesystem with `skills/` and the destination, including on first install. Never clear a folder to pass a check.

   **Apply** only after a successful preview. Pause other writers until the copy finishes.

   ```sh
   python3 "$COPY" "$FROM" "$DEST" --marker SKILL.md --apply --record-version "$VERSION"
   ```

   **Keep a local record.** With `--record-version`, a successful copy prints a final JSON line. By default the helper writes no log. Save receipts privately in order per destination, or use the optional history below.

   | Field | Meaning |
   |---|---|
   | `version` | Source revision supplied by the caller |
   | `installed` | Absolute path of the new copy |
   | `backup` | Previous copy, e.g. `$HOME/.agents/.backup-<id>/security-checker`, or `null` on first install |

   Each update stages a fresh copy. Hidden files and local edits from the old folder stay in its unique backup. Keep backups out of commits.

   **Optional local history.** To save receipts automatically, choose a new absolute file path in an existing private directory outside the project, checkout, copied folders and backups. Avoid links. Use the same file and exact destination spelling for each update and manual restore. Pause other writers to the folders and history. After previewing, use this apply command **instead of** the one above. The final JSON line is unchanged.

   ```sh
   HISTORY="/absolute/path/to/private-directory/folder-copy-history.json"
   python3 "$COPY" "$FROM" "$DEST" --marker SKILL.md --apply --record-version "$VERSION" --history "$HISTORY"
   ```

   To list recorded backups for one destination, oldest first, run this read-only command. The history file must exist. The destination itself may be missing or replaced by a file or link. Listing does not follow that link. Parent directories must remain free of links.

   ```sh
   python3 "$COPY" --history "$HISTORY" --list-backups "$DEST"
   ```

   The JSON array omits copies without a backup. Each row gives the UTC copy time (`time`), path (`backup`), `status`, `backup_version` (old) and `installed_version` (new). For v1 → v2 → v3, the first row points to v1 and the second to v2. Only consider `available` backups. Inspect `changed`, `missing` or `unavailable` (including linked or unreadable) paths separately. Listing never restores or deletes anything.

   Versions are caller labels. The helper reads file contents and compares directory identity, names and bytes against the recorded backup and preceding installation for that destination. Without both matches, `backup_version` is `unknown`. This cannot prove provenance, detect metadata-only edits or find unrecorded backups. Keep history private and unedited. It contains local paths, timestamps, labels and fingerprints.

   **On failure, stop.** Staging leaves the old folder in place. If replacement fails with no destination, the helper tries to move the backup back. After an interruption, inspect both the destination and the printed move path before retrying.

   A missing history file starts a new record on apply. Invalid history, unreadable destination files or a history directory that fails the write permission check stop the copy before replacement. The copy and history are separate operations. If history saving fails after replacement, the copy and backup stay in place. Check the printed paths and history before retrying. A hard interruption can also leave a temporary `.history-*` file. Do not infer a version across a gap.

   **Restore a missing folder or undo an update.** Keep `COPY` and `DEST`. Decode JSON paths with a JSON reader before using them in the shell. Select a backup and version for this destination.

   - To undo a successful update, set `FROM` to its decoded `backup` path. Use the listed `backup_version` for `VERSION`. With manual receipts, use the preceding version only when you know the sequence is complete and the folders were unchanged. For example, the backup named in the v2 receipt holds v1 even if you have since installed v3.
   - If a failed or interrupted copy moved the previous folder and left the destination missing with no new receipt, set `FROM` to the surviving folder at the printed move path. Use the last successful version only if you can confirm the folder was unchanged.
   - Set `VERSION=unknown` if the history is incomplete or the version is uncertain.

   Run only these two commands, one at a time. Check the preview before applying. Keep your chosen `FROM` and `VERSION` throughout. If using history, append `--history "$HISTORY"` to the apply command only.

   ```sh
   python3 "$COPY" "$FROM" "$DEST" --marker SKILL.md
   python3 "$COPY" "$FROM" "$DEST" --marker SKILL.md --apply --record-version "$VERSION"
   ```

   Save the new receipt if recording manually. The copy preserves the chosen backup and backs up any current copy separately. State is unchanged. Continue with step 4 before removing any obsolete backups.

4. **Fill the local cache once.** This downloads and verifies the last 90 days of signed releases:
   ```sh
   python3 "$DEST/scripts/fetch_verify.py" --backfill-days 90
   ```
   If it exits non-zero, stop and show the user the error. Do not retry without verification.
   If your tool runs commands in a sandbox, this step needs network access (GitHub and Sigstore) and write access to the skill's state folder (`python3 "$DEST/scripts/setup.py" --list` prints it). Ask the user to allow that instead of skipping verification.

5. **Set up the project list** (skip if `python3 "$DEST/scripts/setup.py" --list` already shows one). Run `python3 "$DEST/scripts/setup.py" --discover`, show the user its numbered list, and ask which projects to check every time (Claude Code may use its question UI; Codex and Antigravity ask with the numbered list in chat). `--discover` only scans `~/Developer`, `~/code`, `~/projects`, `~/src`, `~/work`, `~/repos` and `~/dev`, so after the list ask once: "Do you keep projects anywhere else?" If the user names folders, run `setup.py --discover --root <dir>` (one `--root` per folder) and show that list too; also offer `setup.py --add-root <dir>`, which saves the folder and finds its projects again on every run. Scan `~/Documents`, `~/Desktop`, `~/Downloads` or `~/Library` only when the user names them. Save the chosen projects with `setup.py --add <path>` (one `--add` per folder). Never edit `config.json` by hand. If the user picks none, the check covers the machine only.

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

## Saved reports

A completed check prints `report: <state>/runs/<date>/<time>/report.md`. The same directory holds `report.json` and `snapshot.json`. Use the printed path to distinguish runs made in the same second.

For `<state>`, `--state-dir` takes precedence over `SECURITY_CHECKER_STATE_DIR`, then `$XDG_STATE_HOME/security-checker`, then the platform default.

| Platform | Default state folder |
|---|---|
| macOS | `~/Library/Application Support/security-checker` |
| Windows | `%LOCALAPPDATA%\security-checker` (falls back to the home directory plus `security-checker`) |
| Linux and other platforms | `~/.local/state/security-checker` |
