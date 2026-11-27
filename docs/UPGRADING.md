# Updating Nnapper without losing scan history

Nnapper's code and scan history are separate. The **data directory** contains `nnapper.sqlite3`, the SQLite WAL files when present, `jobs/` with original Nmap evidence, and `exports/` with generated packages. Preserve the **entire directory** and you preserve job names, settings, progress, attempts, original output, and source-IP history.

## Before an update

1. **Stop all active jobs and Nnapper itself.** Don't back up files while a job or the server is writing them. Stop the GUI process and any headless `run` process that uses the same data directory. Graceful shutdown leaves interrupted jobs paused for manual resumption.
2. Identify the actual data directory. The bundled `./nnapper` defaults to `nnapper-data/` beside it; any explicit `--data-dir` wins. The server prints its active `Data:` directory when starting. Installed `nnapper` via pip uses a different per-user default.
3. Back up the *whole* directory to a path **outside the source tree**, with permissions intact. For example, when in the repository root:

   ```bash
   sudo cp -a ./nnapper-data "$HOME/nnapper-data-backup"
   ```

   If you use an external data directory, replace `./nnapper-data` with its actual absolute path. Use a unique destination for each backup; `cp -a` will nest directories if the destination already exists. Protect backups as sensitive evidence.
4. Verify that the backup contains `nnapper.sqlite3`, `jobs/` and any `exports/` directory you expect.

## Option A — update the same Git checkout

```bash
git status --short
git pull --ff-only
./nnapper
```

The project `.gitignore` excludes `/nnapper-data/`, so a normal pull updates **source files**, not local scan history. Nnapper opens the existing database and resumes its current compatible schema. **Never run `git clean -fdx`, delete the checkout, or reset a worktree containing your only copy of `nnapper-data/`.** `git reset --hard` does not generally delete ignored files, but is not a backup strategy.

If `git status` shows local edits to tracked source, don't overwrite them accidentally: review or commit/stash those changes before pulling. Avoid running Git commands as root unless your repository is deliberately managed that way.

## Option B — install a new ZIP or clone in a different directory

Use a stable external data directory and explicitly pass it every time:

```bash
cd /path/to/new/nnapper
./nnapper --data-dir /absolute/path/to/your/existing/nnapper-data
```

Don't move just the SQLite file: original attempt paths and retained exports also matter. A cloned/extracted application with no `--data-dir` starts with **a new empty** `nnapper-data/` alongside that launcher. Your history may appear missing even though it still exists in the old directory. Point the new launcher at the old directory and it will reappear.

For new installations intended to receive ZIP upgrades, consider starting with an external directory immediately:

```bash
./nnapper --data-dir /absolute/path/to/persistent/nnapper-data
```

## Database upgrades and rollback

Nnapper already uses additive SQLite column/table migrations on startup. Future releases that change schemas should include idempotent migrations and regression tests for existing databases. Schema upgrades may be **forward-only**; code rollback alone may not reverse a migration safely.

If an update fails, shut down the new version. Restore the *entire backup* to the same data-directory path and restart the previously working Nnapper code. Do not run two versions against the same directory simultaneously; Nnapper's lock prevents concurrent access, but it does not replace backups.

A completed whole-job ZIP is a useful evidence export, **not** a replacement for the data directory: it does not restore the editable queue, attempt rows, and job control state by itself.
