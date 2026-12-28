# env-courier

Move `.env` files between laptops. A small local web app encrypts each file with a passphrase you choose; you carry the encrypted data through a synced folder (Google Drive, OneDrive, USB) or a single export file. No accounts, no API keys, no dependencies (only built-in Node).

> **A forgotten passphrase cannot be recovered. By anyone. Ever.** Keep it in your password manager. Until you have restored everything on the new laptop, do not wipe the old one.

## Set up (both laptops)

1. Install Node 20 or newer (`node -v`).
2. Copy this folder to the laptop (git clone, or copy it; it has no `node_modules`).
3. In the folder: `npm start`. A browser tab opens. The link ends in `#token=...`; use that link (a new token is made on every run).
4. First run asks you to create a passphrase. **Use the exact same passphrase on both laptops.**

Data lives in `%USERPROFILE%\.env-courier` (override with `--home <dir>` or `ENV_COURIER_HOME`). Options: `--port 47821`, `--idle-minutes 10`, `--no-open`.

## Move your envs

On laptop A: **Add** each env (upload or paste, give it a name, project and the file name to save as, e.g. `.env.local`). Then **Transfer**:

- **Folder route:** save the path of a synced folder, press **Send to folder**. On laptop B, save the same synced folder and press **Receive from folder**.
- **File route:** **Export everything** gives one `.ecx` file. Move it any way you like (it is encrypted), then on laptop B choose it under **import**.

On laptop B open an entry and use **Restore here** with the project folder. You get a byte-identical file. If a different file is already there you see which variable names differ (never values) and must confirm before it is replaced.

### Bulk import and restore (the **Projects** tab)

- **Import from this laptop:** save the folder that holds your projects (e.g. your Desktop) and press **Scan**. It lists every `.env*` file with the project name (from the git remote, else the folder name) and its full path, shows variable names only, and imports the ones you tick. Each entry remembers its project folder as a path below the scanned folder (e.g. `CV App/group/site`) plus a sub-folder inside the project (e.g. `apps/api`), so two projects that are both called `site` stay separate. It skips template files such as `.env.example`, folders such as `node_modules`, and symlinks, and looks 5 levels deep.
- **Nothing is left out silently:** a **Left out** list shows every `.env*` file or folder that was not imported and why (unsupported name, larger than 1 MiB, binary, directly in the projects folder, folder deeper than 5 levels, link not followed, unreadable, or the 500 file / 20000 folder limits).
- **Restore onto this laptop:** on laptop B, save the folder where your projects are cloned and press **Preview restore**. Files are placed at the same relative path. The preview shows what would be created, what is identical, what differs (variable names only) and which project folders are missing. It never creates project folders and never guesses: for a missing project you can point it at that project's folder on this laptop. Every folder on the way must be a real folder (symlinks and junctions are refused). **Create the missing files** writes only files that do not exist yet. A file that exists and differs is replaced only if you click **Overwrite this file**, and the old one is kept encrypted in `history/`.
- Entries saved before this change (single folder name) still restore. They are not matched to a rescan of the same file, so a rescan lists them as new; delete the older entry if you do not want both.

Nothing is overwritten silently in either direction. If the same entry differs on both sides you get a "differs" row with the variable names that changed and a button to take the other version.

### History and deleted entries

- **History** (on each entry): every edit, every restored old version and every file a **Restore here** replaced in a project folder is kept, encrypted, and listed with the variable names that would change. You can restore one (the version it replaces is kept too, so it can be undone), download it, or delete it for good. The newest 30 versions per entry are kept.
- **Deleted entries** (bottom of the list): deleting an entry moves it here, still encrypted. **Bring it back** or **Delete for good**.
- **Delete sync:** deleting an entry also writes a small encrypted deletion marker, which travels in the synced folder and in export files. When the other laptop receives it, the entry moves into its **Deleted entries** too, and the encrypted copy is removed from the synced folder so deleted secrets do not linger in the cloud. Old export files cannot bring a deleted entry back.
- **Never silent:** if the other side changed the entry after it was deleted (or you did), you get a row explaining it, with a button to delete anyway, keep the changed version, or bring it back. Bringing a deleted entry back gives it a fresh timestamp, so the other laptop treats it as a change and asks.
- Permanently deleting from **Deleted entries** or **History** cannot be undone. The deletion marker stays so sync keeps working.

## How it is protected

- **Encryption:** scrypt (N=2^17, r=8, p=1) derives the key, AES-256-GCM encrypts, via Node's built-in `crypto` (OpenSSL). Each file has its own random IV; the header is authenticated. Names, projects and file names are inside the encryption; files on disk and in the sync folder are named by random id.
- **Local server:** listens on `127.0.0.1` only; checks the `Host` header (anti DNS rebinding) and `Origin`; every API call needs a per-run random token sent as a header (so other websites cannot call it); JSON-only bodies; strict CSP; size limits.
- **Passphrase prompt:** 5 wrong tries, then a growing lockout (30 s doubling, max 15 min). Auto-lock after 10 idle minutes wipes the key from memory.
- **Restore:** file names are restricted to a safe set (no folders, no Windows reserved names), the target must be a regular file (never a symlink), writes are atomic (temp file then rename), and the folder must be an absolute existing path.
- Env values are never logged and are only returned when you press Reveal or Download.

## Known limits (not closed)

- The passphrase and derived keys are in the Node process memory while unlocked. Malware running as you could read them.
- The lockout counter is in memory; restarting the app resets it. The real defence against someone holding your encrypted files is the passphrase strength plus scrypt cost, so choose a long passphrase.
- File sizes and the number of entries are not hidden from whoever sees the sync folder.
- Revealed or downloaded values pass through the browser (and your Downloads folder for exports/downloads). Delete downloads afterwards.
- Deletion markers and history files keep a deleted entry's name and project (encrypted) until you delete them for good. Timestamps on the two laptops are compared, so a badly wrong clock on one laptop can make a change look older or newer than it is; conflicts are always shown, never applied silently.
- Another local user or process that can read the terminal output could see the run token. Only a single trusted user is assumed.
- Scan reads files only from the folder you choose, and the server re-reads them itself on import (the browser never supplies file contents). Project-guessing from a git remote only reads `.git/config`.
- Single-user, single-machine tool: no HTTPS (loopback only).

## Develop

`npm test` runs the suite (crypto, tampering, wrong passphrase, cross-origin, DNS rebinding, lockout, idle lock, traversal, overwrite confirmation, and a full laptop A to laptop B move using temporary folders). Only made-up env data is used.

## Later milestones (not built)

Milestones 1 (vault, transfer), 2 (scan, restore into projects) and 3 (history, delete sync) are done.

 A per-variable merge when both laptops edited the same file; naming scanned entries from their path; an optional direct Google Drive API.
