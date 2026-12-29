# env-courier

A small personal tool for moving `.env` files (and other secret config files) between two laptops without ever putting a readable secret in the cloud.

You run it on your own machine. It opens a page in your browser, you store your env files in an encrypted vault, and you carry the **encrypted** data to the other laptop through any folder you already sync (Google Drive for desktop, OneDrive, Dropbox, a USB stick) or through one export file. On the other laptop you unlock with the same passphrase and put the files back into your projects, byte for byte.

- No accounts, no Google login, no API keys, no OAuth app.
- No npm packages at all. It uses only what ships with Node (`node:crypto`, `node:http`, `node:fs`).
- Everything runs on `127.0.0.1`. Nothing is sent anywhere by the app itself.

> **If you forget your passphrase, your data cannot be recovered. By anyone. Ever.** There is no reset, no backdoor and no recovery key. Keep the passphrase in your password manager. Do not wipe your old laptop until you have checked that every file is back on the new one.

---

## Contents

1. [How it works in one minute](#how-it-works-in-one-minute)
2. [Requirements](#requirements)
3. [Install and start (both laptops)](#install-and-start-both-laptops)
4. [What happens when you start it](#what-happens-when-you-start-it)
5. [First run: create the passphrase](#first-run-create-the-passphrase)
6. [The screens, one by one](#the-screens-one-by-one)
7. [Moving to a new laptop: the full walkthrough](#moving-to-a-new-laptop-the-full-walkthrough)
8. [Keeping two laptops in sync afterwards](#keeping-two-laptops-in-sync-afterwards)
9. [What the tool does when something conflicts](#what-the-tool-does-when-something-conflicts)
10. [Security: what protects your secrets](#security-what-protects-your-secrets)
11. [Where everything is stored](#where-everything-is-stored)
12. [Command line options](#command-line-options)
13. [Limits](#limits)
14. [Known risks that are not closed](#known-risks-that-are-not-closed)
15. [Troubleshooting](#troubleshooting)
16. [Tests](#tests)
17. [Project layout and internals](#project-layout-and-internals)

---

## How it works in one minute

```
 Laptop A                                              Laptop B
 --------                                              --------
 project folders                                       project folders
   shop/.env  blog/.env                                  (cloned from git, no .env yet)
        |                                                      ^
        | Scan + Import                                        | Restore
        v                                                      |
 +----------------+      encrypted files only        +----------------+
 |  env-courier   |  ------------------------------> |  env-courier   |
 |  vault         |   synced folder  or  .ecx file    |  vault         |
 |  (encrypted)   |  <------------------------------ |  (encrypted)   |
 +----------------+                                   +----------------+
        same passphrase on both laptops
```

1. **Add** env files to the vault (one by one, or by scanning your projects folder). Each is encrypted on your disk.
2. **Send** the encrypted vault through a synced folder, or **export** one `.ecx` file.
3. On the other laptop, **receive** or **import**, unlock with the **same passphrase**, and press **Restore** to write the files back into each project.

The cloud or USB stick only ever holds encrypted data. Project names, file names, variable names and values are all inside the encryption. Files are stored under random ids.

---

## Requirements

- Windows 10 or 11. It also runs on macOS and Linux, but the automatic browser opening in `npm start` uses the Windows `start` command; elsewhere run with `--no-open` and open the printed link yourself.
- **Node.js 20 or newer.** Check with `node -v`. Download it from nodejs.org if needed.
- A modern browser (Edge, Chrome, Firefox).
- To move files: a folder that is synced between the laptops (for example a Google Drive for desktop folder), or any way to copy one file (USB stick, email to yourself, a messaging app). Whatever you use only ever sees encrypted data.

You do **not** need to run `npm install`. There are no dependencies.

---

## Install and start (both laptops)

Do this on **laptop A** and again on **laptop B**.

1. Get the code onto the laptop:
   ```powershell
   git clone https://github.com/Drifty-Cyber/env-courier.git
   cd env-courier
   ```
   (Or copy the folder over. It has no `node_modules`.)
2. Start it:
   ```powershell
   npm start
   ```
3. Your browser opens on the app. If it does not, the terminal prints a link like
   `http://127.0.0.1:47821/#token=...`. Open that exact link.
4. To stop it, press `Ctrl+C` in the terminal. Your data stays in the vault folder.

Every time you start the app it prints a **new one-time link**. Always use the link from the current run. A page opened without the token only shows "Open the app from its link".

---

## What happens when you start it

`npm start` runs `node src/cli.js`, which does this, in order:

1. Picks the data folder: `%USERPROFILE%\.env-courier` (or `--home`, or the `ENV_COURIER_HOME` variable) and creates it if missing.
2. Starts a small web server bound to `127.0.0.1` only, so nothing on your network can reach it. The default port is `47821`. If the port is busy it tells you to use `--port`.
3. Generates a random **run token** (32 random bytes). It exists only in memory and in the link it prints.
4. Prints the data folder and the link, then opens the link in your default browser.
5. Serves the page. The page reads the token from the link, keeps it in that tab's session storage, removes it from the address bar, and sends it as a header (`X-Courier-Token`) on every request.
6. Logs one short line per request (`GET /api/entries 200`). It never logs a body, a value, a name or the passphrase.
7. Locks itself after 10 idle minutes (keys wiped from memory), and when you press Lock or stop the app.

On every request the server checks: the `Host` header must be `127.0.0.1:<port>` or `localhost:<port>`, any `Origin` header must be the app itself, the token must match, and write requests must be JSON (or binary for import). Anything else is rejected before any work is done.

---

## First run: create the passphrase

The first time (per laptop) you see **Create your passphrase**.

- Choose at least 12 characters. A few random words works well.
- Type it twice.
- **Use the exact same passphrase on both laptops.** Data encrypted on A can only be opened on B with the same passphrase. If B's passphrase differs, receiving or importing fails with a clear message and nothing is imported.

Next time you start the app you see **Welcome back**. Enter the passphrase to unlock.

Passphrase protection in the app:

- 5 wrong tries, then a lockout that starts at 30 seconds and doubles each time (maximum 15 minutes). The right passphrase is also refused during a lockout.
- The passphrase is never stored. A small check file in the vault is decrypted to tell whether it is right.
- Ten idle minutes lock the vault automatically and wipe the keys from memory.

---

## The screens, one by one

The top bar has **Vault**, **Projects**, **Transfer** and **Lock** (icons only on narrow windows). Light and dark follow your system setting.

### Vault

Left: your entries grouped by project, with a search box (name, project, file name or variable name). Right: the selected entry.

**Add** an env file:

1. Press **Add**.
2. Give it a **Name** (for example `Production`) and a **Project** (for example `shop-api`).
3. **Saved as** is the file name it will have when restored, for example `.env` or `.env.local`. Only letters, digits, dot, dash and underscore are allowed (no folders).
4. Choose the file (this keeps the exact bytes, including line endings) **or** paste the text.
5. **Save**. It is encrypted before it is written.

**The entry page** shows the project, file name, last change, size and a table of variable **names**. Values are hidden (`••••••••`) by default.

- **Reveal values (30 s)** fetches the content and shows values for 30 seconds, then hides them again.
- **Download** saves the file exactly as stored.
- **Edit** changes the name, project or file name, and optionally replaces the content. The old version is kept in History.
- **Delete** needs a second click to confirm. It moves the entry to **Deleted entries**.
- **Put it back in a project**: type a project folder (an absolute path) and press **Restore here** to write the file there. If a different file is already there, you see which variable **names** were added, removed or changed (never values) and you must confirm before it is replaced. The file that gets replaced is kept, encrypted, in History.
- **History**: press **Show earlier versions** to list every earlier version, plus any file that a restore replaced in a project folder. For each you see which variable names would change if you restored it. You can **Restore this version** (the version it replaces is also kept, so a restore can be undone), **Download** it, or **Delete** it for good (second click to confirm). The newest 30 versions per entry are kept.

**Deleted entries** (under the list): everything you deleted, still encrypted. **Bring it back**, or **Delete for good** (second click to confirm, cannot be undone). Each item says what deleting it for good also removes: the entry's earlier versions and any replaced-file backups that belong to it alone. History is never removed while the entry is live again or another deleted copy of it remains, and a backup that could belong to another entry (same project and file name) is kept.

**Left over from earlier deletions** appears under Deleted entries only if older versions of an entry that was deleted for good before this was fixed are still stored. They are listed, never removed automatically, and you can remove each group yourself.

### Projects

For doing many files at once.

**Projects folder**: the folder that holds your project folders, for example your Desktop. Press **Save folder**.

**Import from this laptop**: press **Scan for env files**.

- It walks the folder (5 levels deep, never following symlinks or junctions) and lists every `.env`, `.env.local`, `.env.production` and similar file.
- Only **names** of variables are shown, never values.
- It works out each file's **project**: the top-most parent folder that has `.git`, `package.json`, `composer.json`, `pyproject.toml`, `artisan`, `requirements.txt`, `go.mod` or `Cargo.toml` (so monorepos stay together). The project name comes from the `origin` git remote if there is one, else the folder name.
- Each entry remembers **where it lives** as a path below the scanned folder (for example `CV App/group/site`) plus a sub-folder inside the project (for example `apps/api`). Two different projects that are both called `site` stay separate because their paths differ.
- Status per file: **new**, **same** (already in the vault, identical) or **changed** (in the vault but the file has changed). New files are ticked by default. Press **Import selected**. The server re-reads the files itself; the browser never supplies file contents.
- Skipped on purpose and not listed: templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`), and folders such as `node_modules`, `.git`, `vendor`, `.next`, `dist`, `build`, `.venv`, `storage`.
- **Nothing else is left out silently.** A **Left out** list shows every other file or folder that was not imported, with the reason: file name not supported (for example `.env copy`), larger than 1 MiB, looks binary, sits directly in the projects folder, folder deeper than 5 levels, link not followed, unreadable, a folder name Windows would not accept, or the 500 file and 20000 folder limits.

**Restore onto this laptop**: press **Preview restore**.

- Each saved file is looked up at the same relative path under the folder you saved, for example `<projects folder>\CV App\group\site\.env`.
- The preview shows, per file: **will create**, **identical**, **differs** (with the variable names that differ), **folder not found**, or **error**. It writes nothing.
- It never creates project folders. Clone your repositories first, then restore.
- Every folder on the way must be a real folder. A symlink or junction in the path is refused, so nothing can be written through a link.
- **Create the missing files** writes only files that do not exist yet. A file that exists and differs is replaced only when you click **Overwrite this file** on that row (and the old one is kept, encrypted, in History).
- If your projects are grouped differently on this laptop, each missing project gets a box: type the folder where that project lives now and press **Use this folder**. Its files go inside that folder in the same sub-folders as before. The tool never guesses.
- Entries added by hand (not by Scan) have no project folder. A notice counts them; restore those one by one from the Vault.

### Transfer

Two routes. Both only ever carry encrypted data.

**Synced folder**

1. Type the path of a folder that is synced between your laptops (for example `C:\Users\you\Google Drive\env-courier`). Press **Save folder**. The folder must already exist.
2. **Send to folder** writes one encrypted file per entry (`<random id>.ecv`) and one small encrypted deletion marker for each entry you deleted (`<random id>.ecd`).
3. On the other laptop, save the path of the same synced folder (the path may be different there) and press **Receive from folder**.
4. The result list says what was added, replaced, deleted, left alone, or needs your decision.

**One export file**

1. **Export everything** downloads `env-courier-YYYY-MM-DD.ecx`, a single encrypted file containing all entries and deletion markers.
2. Move it any way you like.
3. On the other laptop, use **Import an export file**.

The same rules apply to both routes: nothing is overwritten or deleted without your confirmation.

---

## Moving to a new laptop: the full walkthrough

### Before you start

- Pick a passphrase and put it in your password manager.
- Decide the route: a synced folder (recommended for dozens of projects) or an export file.

### On the old laptop (A)

1. `npm start`, create the passphrase.
2. Open **Projects**, save your projects folder (for example your Desktop), press **Scan**.
3. Read the list and the **Left out** list. Fix anything important (rename an oddly named file, for example) and scan again. Add anything unusual by hand from **Vault**, then **Add**.
4. **Import selected**.
5. Open **Transfer**, save the synced folder, press **Send to folder** (or **Export everything**).
6. Wait for your sync client to finish uploading. Check the folder contains `.ecv` files.

### On the new laptop (B)

1. Install Node 20 or newer, clone this repo, run `npm start`.
2. Create the passphrase. **It must be the same passphrase as on A.**
3. Clone your project repositories into place (the `.env` files are the one thing git does not bring).
4. Open **Transfer**, save the synced folder, press **Receive from folder** (or import the `.ecx` file). All entries show as **added**. If it says none of the files could be decrypted, the passphrase differs from A.
5. Open **Projects**, save the folder that holds your projects on B, press **Preview restore**.
6. Check the preview. If a project is at a different path on B, use **Use this folder** on its row. Then press **Create the missing files**.
7. Spot check: open an entry, **Reveal values**, compare with the old laptop. Run a project.
8. Keep laptop A until you are sure every project works.

### Afterwards

Empty the synced folder (and delete any export file) if you do not want to keep the encrypted copy in the cloud. Also delete downloaded or exported files you no longer need.

---

## Keeping two laptops in sync afterwards

The tool is not a background sync client. You press the buttons when you want to sync.

- Changed a file on A: scan or edit it, then **Send to folder**. On B: **Receive from folder**.
- Entries are matched by their id, so the same entry is recognised on both laptops. Edits keep earlier versions in History.
- **Deleting** an entry creates an encrypted deletion marker. The marker records exactly which versions the deleting laptop had (the deleted one, plus up to 64 earlier ones, as one-way fingerprints of content, name, project, file name and location). The other laptop deletes without asking only when its copy is one of those versions. When it is, the entry moves into its **Deleted entries**, and the encrypted copy is removed from the synced folder so deleted secrets do not linger in the cloud. An old export file cannot bring a deleted entry back.
- Anything else, such as an edit, a rename or a move that the deleting laptop never saw, is shown as a conflict and kept. Clocks are not used for this. If you accept deleting a folder copy that differs, it is first kept encrypted under **Deleted entries**.

---

## What the tool does when something conflicts

The rule everywhere: **it never overwrites or deletes something that differs without telling you and waiting for your click.** Whatever gets replaced or deleted is kept, encrypted, in History or Deleted entries.

| Situation | What you see | Your choices |
| --- | --- | --- |
| Same entry differs between this laptop and the folder or file | "differs", the variable names that were added, removed or changed, and which side is newer | Take incoming (receive), or overwrite the folder copy (send). Your replaced copy is kept in History |
| A file already exists in the project folder and differs | The names that differ | Overwrite (old file kept encrypted), or leave it |
| Deleted on the other laptop, but this copy holds work that laptop never had (an edit, a rename or a move, even with an older timestamp) | "deleted", with the reason | Delete it here too (kept under Deleted), or keep it |
| You deleted it, but the other laptop has work you never had, or brought it back | "deleted", with the reason | Bring it back, or leave it deleted |
| Deleted on the other laptop, and you are sending | "waiting" | Receive first |
| You deleted it, but the folder copy holds work you never had | "deleted", with the reason | Delete it from the folder anyway (the copy is kept under Deleted), or leave it |
| Project folder missing on this laptop | "folder not found" with the first missing folder | Choose the folder for that project, or clone it first |
| A folder on the way is a symlink or junction | "error" | Fix the path; the tool will not follow links |
| Wrong passphrase, damaged or tampered file | A clear error; nothing imported | Check the passphrase, re-copy the file |

Whether a deletion applies is decided by what the deleting laptop provably had, not by clocks. Timestamps are only used to say which side looks newer in a "differs" row, where a wrong clock can mislead but never causes a silent overwrite. Deletion markers written by the previous version (they only record content, name and project) are still read: they delete silently only when those match, and ask otherwise; a file name or location change cannot be seen by them.

---

## Security: what protects your secrets

### Encryption

- **Key derivation:** scrypt, N = 2^17, r = 8, p = 1 (about 128 MiB of memory and about 0.3 s per derivation), with a random 16 byte salt, via Node's built-in `crypto` (OpenSSL).
- **Encryption:** AES-256-GCM (authenticated). A fresh random 12 byte IV for every encryption. The file header (type, cost parameter and salt) is authenticated too, so changing any byte makes decryption fail. A test flips every single byte of a file to prove it.
- **What is encrypted:** entry content, name, project, file name, project path, timestamps, and deletion markers. On disk and in the synced folder the only things visible are random file names, file sizes and modification times.
- **Untrusted files:** the key-derivation cost stored in a file is range-checked before any work, so a hostile file cannot make the app burn memory. Every decrypted entry is validated again (id, file name, folder names, size, base64) before use.

### The local server

- Binds to `127.0.0.1` only. Not reachable from your network.
- `Host` header check (stops DNS rebinding) and `Origin` check (stops other websites calling it).
- A per-run random token is required on every API call, compared in constant time. It is sent as a header, never as a cookie, so another website cannot make your browser send it.
- Writes must be `application/json` (or `application/octet-stream` for import), so plain HTML forms from other sites are refused.
- Strict Content Security Policy (scripts, styles and images only from itself, no framing), `no-store` caching, no referrer.
- Request size limits. The page is built from text nodes only, never `innerHTML`.
- Logs contain method, path and status only.

### Files and folders

- Restore only writes a **safe file name** (letters, digits, dot, dash, underscore; no folders, no Windows reserved names, no trailing dot) into a folder you named. Project folder names are checked segment by segment.
- Targets must be regular files, never symlinks. Every existing parent folder must be a real directory, never a symlink or junction.
- All writes are atomic: a temporary file is written and flushed, then renamed. A crash cannot leave half a file.
- A hostile export file or folder cannot smuggle a path (`..\..\x`, `C:\x`) into a restore. This is tested.

### What is deliberately not done

- No telemetry, no network calls, no auto-update.
- No hardcoded secrets, shared passwords or backdoors. The vault can only be opened with your passphrase.

---

## Where everything is stored

Default: `%USERPROFILE%\.env-courier` (change with `--home` or `ENV_COURIER_HOME`).

```
.env-courier\
  config.json            the two folder paths you saved (not secret)
  vault\
    check.ecv            tiny encrypted file used to check your passphrase
    entries\<id>.ecv     one encrypted file per entry
    tombstones\<id>.ecd  encrypted deletion markers
    history\             older versions, deleted entries, files a restore replaced (all encrypted)
```

In the synced folder you will see only `<id>.ecv` (entries) and `<id>.ecd` (deletion markers). An export is one `.ecx` file.

File types and their magic bytes: `ECE1` entry, `ECD1` deletion marker, `ECX1` export bundle, `ECC1` passphrase check.

Back up the `.env-courier` folder like any other important data. It is useless without the passphrase, and the passphrase is useless without it.

---

## Command line options

```powershell
npm start                                   # normal start, opens the browser
node src/cli.js --no-open                   # do not open a browser, just print the link
node src/cli.js --port 50000                # use another port (default 47821)
node src/cli.js --home D:\secure\courier    # use another data folder
node src/cli.js --idle-minutes 5            # auto-lock sooner (default 10, max 600)
```

`ENV_COURIER_HOME` sets the data folder without a flag.

---

## Limits

| Thing | Limit |
| --- | --- |
| Size of one env file | 1 MiB, text only (no NUL bytes) |
| Entries in the vault | 5000 |
| Import file size | 64 MiB |
| Versions kept per entry | newest 30 |
| Scan depth / files per scan / folders visited | 5 levels / 500 / 20000 |
| Project path depth | 6 folders, plus up to 8 for the sub-folder |
| Passphrase | 12 to 1024 characters |
| Wrong passphrase tries before lockout | 5 (then 30 s, doubling, up to 15 min) |
| Idle time before auto-lock | 10 minutes (adjustable) |

---

## Known risks that are not closed

These are the honest edges of a small local tool.

- While unlocked, the passphrase and derived keys sit in the memory of the Node process. Malware that runs as you could read them.
- The lockout counter is in memory. Restarting the app resets it. The real protection against someone who holds your encrypted files is your passphrase strength and the scrypt cost, so choose a long passphrase.
- Someone who can see your synced folder can see how many entries you have, and their approximate sizes and change times.
- Values you **Reveal** or **Download** pass through the browser, and downloads and exports land in your Downloads folder. Delete them afterwards.
- Deleted entries and old versions are kept (encrypted, including their names and projects) until you delete them for good.
- The run token is printed in the terminal. Anyone who can read that terminal, or your processes, as you could use it while the app runs. A single trusted user is assumed.
- There is no HTTPS. It is loopback only, by design.
- Timestamps only label which side looks newer in a "differs" row. A wrong clock can mislead that label, but every conflict is still shown to you. Deletions do not use clocks.
- A deletion marker holds up to 64 fingerprints of earlier versions (one-way hashes). They reveal nothing readable, but they are kept after "Delete for good" so sync keeps working.
- Replaced-file backups made by Restore can only be matched to an entry by project and file name, so a backup that could belong to two entries is never removed automatically.
- Entries saved by an early version (a single folder name instead of a path) still restore, but a rescan will list the same file as new. Delete the older entry if you do not want both.

---

## Troubleshooting

| Problem | What to do |
| --- | --- |
| Browser says "Open the app from its link" | Use the full link printed in the terminal (it ends with `#token=...`). A new one is printed each run |
| "Port 47821 is busy" | Another copy is running. Stop it, or use `--port 47822` |
| "None of the files in that folder could be decrypted" | The passphrase on this laptop differs from the one used on the other laptop. The only fix is using the right passphrase |
| "Too many wrong passphrases. Try again in N s" | Wait, then try again |
| The folder shows no files to receive | Your sync client has not finished. Wait and try again. Check the folder path is the synced one |
| Scan lists nothing | Check the **Left out** list under the results, and check the projects folder path |
| Restore says "folder not found" | Clone the project first, or use **Use this folder** to point it at where the project lives |
| Restore says a folder on the way is a link | A symlink or junction is in that path. Choose the real folder |
| "File name not supported" in Left out | Only names like `.env`, `.env.local`, `.env.production` are accepted. Rename the file or add it by hand |
| Locked suddenly | It auto-locks after 10 idle minutes. Unlock again; nothing is lost |

---

## Tests

```powershell
npm test
```

Runs 71 tests with Node's built-in test runner. Only made-up data is used. They cover:

- **Crypto:** round trip, wrong passphrase, every single flipped byte detected, truncated and wrong-type data, hostile KDF cost, wiped keys.
- **Server protections:** missing or wrong token, wrong `Host` (DNS rebinding), cross-origin requests, form content types, oversized bodies, security headers, lockout after wrong passphrases, locked vault, idle auto-lock, values never in listings, logs or file names on disk.
- **Files:** unsafe and Windows-reserved names refused, restore needs an absolute existing folder, overwrite needs confirmation, byte-identical restore with CRLF and BOM, no temp files left, symlink and junction targets refused, hostile bundles with traversal paths rejected.
- **Full moves:** laptop A to laptop B through a shared folder and through an export file (two temporary folders), a different passphrase refused, tampered files refused, conflicts never applied silently.
- **Projects:** nested folders with spaces, two projects with the same name kept apart, restore into a second root, different grouping with user-chosen folders, symlinked parents refused, every left-out file reported, scan limits.
- **History and deletes:** version list and restore (and undo), per-entry isolation, cap, deleted entries, undelete, delete sync through a folder and through a file, stale exports unable to resurrect an entry, every delete-versus-edit conflict, tampered or hostile deletion markers.
- **Deletion rules:** an independent edit with an older timestamp or a slow clock is never deleted silently (pull, push and export file), metadata-only edits are asked about, an out-of-date copy is still deleted without a prompt, an undelete is never deleted again, old markers still work, hostile markers are rejected, a differing folder copy is kept before it is unlinked.
- **Delete for good:** earlier versions and matching backups are removed with the entry, never for a live id, another entry or another deleted copy; leftovers from older purges are listed and only removed on request.

---

## Project layout and internals

```
src/
  cli.js       command line: options, starts the server, opens the browser
  server.js    the local HTTP server and its protections (host, origin, token, limits, lockout, idle lock)
  vault.js     entries, history, deleted entries, deletion markers, scan, restore, folder and bundle transfer
  crypto.js    scrypt + AES-256-GCM wrapper, file format, key cache that can be wiped
public/
  index.html   the page shell (no inline scripts or styles)
  app.js       the whole UI (plain JavaScript, inline SVG icons)
  style.css    light and dark theme, responsive, reduced motion respected
test/          the test suite
```

### Local API (for reference)

Every path needs the `X-Courier-Token` header. Everything except `status`, `create`, `unlock` and `lock` also needs an unlocked vault.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/status` | initialised, unlocked, saved folders |
| `POST /api/create`, `/api/unlock`, `/api/lock` | passphrase handling |
| `GET/POST /api/entries`, `GET/PUT/DELETE /api/entries/:id` | list (names only), add, read, change, delete |
| `GET /api/entries/:id/content` | the file itself (on explicit request) |
| `POST /api/entries/:id/restore` | write the file into a folder (confirmation needed to replace) |
| `GET /api/entries/:id/versions`, `.../versions/:vid/content`, `POST .../versions/:vid/restore`, `DELETE .../versions/:vid` | version browser |
| `GET /api/trash`, `POST /api/trash/:tid/restore`, `DELETE /api/trash/:tid` | deleted entries (purging also removes the entry's earlier versions) |
| `GET /api/leftovers`, `DELETE /api/leftovers/:id` | older versions left behind by earlier purges |
| `PUT /api/folder`, `PUT /api/projects-root` | remember the two folder paths |
| `POST /api/transfer/push`, `/api/transfer/pull` | synced folder route |
| `POST /api/export`, `POST /api/import` | export file route |
| `POST /api/scan`, `/api/scan/import`, `/api/restore-all` | projects: scan, import, bulk restore |

### Why it is built this way

- **Plain Node and no packages:** the only code that touches your secrets is Node's own crypto plus a small amount of code you can read. There is no supply chain to trust.
- **One encrypted file per entry:** folder sync tools handle many small files well, a change to one entry changes one file, and nothing in a file name reveals anything.
- **Never decide silently:** every overwrite and every deletion that could lose something waits for a click, and whatever is replaced is kept encrypted.

### Possible future work

A per-variable merge when both laptops edited the same file; naming scanned entries from their path; an optional direct Google Drive API connection.
