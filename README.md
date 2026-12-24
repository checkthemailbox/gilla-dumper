# Gilla Dumper

A Rust desktop app that watches for a connected Meta Quest headset, detects the
installed Gilla build, pulls the APK only when that build has not been dumped
yet, and automatically dumps it.

The app opens a graphical window by default. The same binary also has a
command-line mode for scripts.

## What it does

1. Runs `adb devices -l` and finds a Quest/Meta headset.
2. Reads `com.playgilla.gilla` version code, version name and APK path from the
   headset with `adb shell dumpsys package` / `pm path`.
3. Compares the build with `gilla-dumps/state.json` and the existing dump files.
   If the same build is already complete, it does not pull again.
4. Pulls `base.apk` to `gilla-dumps/<package>/gilla-<versionCode>.apk` when the
   build is new, or when the remote file size changed.
5. Dumps the APK automatically:
   - `apk-info.json`, `files.txt`, `report.md`
   - wrapped metadata and GMW1 outer metadata
   - decrypted custom metadata header and sections
   - printable strings and Gilla symbol strings
6. Keeps watching for a new release or another headset.

## Build and start

```sh
cd gilla-dumper
cargo build --release

# Open the graphical app (default)
./target/release/gilla-dumper
```

The window starts watching as soon as it opens. It shows the current status,
the latest dump summary, and an activity log.

Window controls:

- **Stop watching** pauses automatic checks. **Start watching** turns them back
  on and checks now.
- **Check now** checks the headset once without waiting for the next timer.
- **Open output folder** opens the dump folder in your file manager.
- **Open report** opens the newest `report.md`.
- **Settings** lets you change the output folder, check interval, headset
  serial, metadata decryption and force pull.
- **Advanced** holds the adb path and package name fields.
- **Force pull and dump on next check** is one-shot. The app clears it after
  the next check succeeds. If the check fails, the option stays on.

Options can also be passed to the window:

```sh
./target/release/gilla-dumper --gui --out /path/to/dumps --serial 1WMHH86BVH1371
```

## Command-line mode

```sh
# Check once and exit
./target/release/gilla-dumper --once

# Keep watching in the terminal
./target/release/gilla-dumper --watch

# Choose output directory or a specific headset
./target/release/gilla-dumper --out /path/to/dumps --serial 1WMHH86BVH1371

# Dump a local APK without a headset
./target/release/gilla-dumper --apk /path/to/gilla.apk --out /tmp/gilla-dumps
```

Useful options:

- `--gui` opens the window. With no arguments, the window opens by default.
- `--force` pulls and dumps again even if the build is already recorded. In
  watch mode it is one-shot: it applies to the next check and stays set if that
  check fails.
- `--no-decrypt` does only the basic APK dump. A later normal run re-dumps
  the saved APK with decryption instead of pulling it again.
- `--interval <seconds>` sets the watch poll interval (default 10).
- `--adb <path>` selects the adb executable (default `adb`, or `$ADB`).

Do not mix `--gui` with `--once`, `--watch` or `--apk`. Those three options run
the command-line mode.

## Output layout

```
gilla-dumps/
  state.json
  com.playgilla.gilla/
    gilla-513271.apk
    dump-513271/
      apk-info.json
      files.txt
      report.md
      metadata/
        global-metadata.wrapped.dat
        global-metadata.outer.dat
        global-metadata.decrypted.dat
        header.bin
        metadata-info.json
        strings.txt
        gilla_symbols.txt
        sections/section-1.bin ... section-7.bin
```

## Native helper

Gilla has two custom metadata layers. The Rust app handles all files, adb,
state, GMW1 decryption, XOR metadata decryption, string extraction and reports.
A small Python helper (`helper/inspect_native.py`, embedded in the binary) uses
`unicorn` and `capstone` to:

- emulate the small ARM64 key-generation VM in libgmw.so;
- locate the metadata loader in libil2cpp.so and read its seed, S-box address,
  header size and section descriptors.

New Gilla builds usually need these packages:

```sh
python3 -m pip install --user unicorn capstone
```

Set `GILLA_PYTHON` to use a different Python interpreter. If the helper is
unavailable, the app still dumps the APK and uses built-in profiles for known
Gilla builds (511325 and 513271). For an unknown build it records a warning in
`report.md` and keeps the APK plus the wrapped metadata.

An incomplete dump (for example, decryption failed on a new build) is saved in
`state.json` as not complete. On the next check the app reuses the saved APK and
retries the dump without pulling the APK again. The watch mode waits 60 seconds
before this retry instead of using the normal check interval. A failed dump is
written to a staging directory, so it does not remove a previous good dump.
Stale staging directories from stopped processes are removed before a new dump.

## Notes

- The app needs `adb`, USB debugging enabled on the headset, and authorization
  accepted inside the headset.
- The graphical app uses `xdg-open` on Linux to open folders and reports.
- Split APK installs are reported; Gilla is currently a single `base.apk`.
- The app never installs, uninstalls or modifies apps on the headset.
