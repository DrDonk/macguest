# macguest

A small program that runs the OC4VM VMX editor page (`macguest.html`) on your own
computer and does its file reading and writing. The page then saves `.vmx` files in
place from any browser, including Safari and Firefox, which can't do that on their
own.

It's one self-contained binary (about 6 MB) with the page built in. Nothing is
installed, and nothing is reachable from the network.

## Use

```
macguest                     # opens the editor in your default browser
macguest "macOS 14.vmx"      # ... with this file already open
```

The page is the same as the one on GitHub Pages, with a **Helper mode** note at the
bottom. **Open…** shows the system's file dialog, the full path appears in the file
box, and **Save changes** writes the file directly. With **Create a backup**
ticked, the original goes to `<name>.vmx.bak` next to it.

**Open…** starts where you left off: in the folder of the last `.vmx` you opened,
with that file selected, and with the file type set to *VMware VM configuration*.
This is kept across runs in `macguest/last-vmx` in your user config folder
(`~/.config` on Linux, `~/Library/Application Support` on macOS, `%AppData%` on
Windows). The first time, it starts in VMware's default VM folder.

The helper stops when you press Ctrl+C or close its terminal window, and by itself
3 minutes after the page was closed.

| Flag            | Meaning                                                      |
|-----------------|--------------------------------------------------------------|
| `-port N`       | listen on port N (default: any free port)                    |
| `-no-browser`   | don't open a browser, just print the address                 |
| `-idle 10m`     | how long after the page is closed to quit (`0` = never)      |
| `-version`      | print the version                                            |

On macOS, the downloaded binary is quarantined. Clear that once with
`xattr -d com.apple.quarantine macguest-darwin-arm64`, or sign it. Use the
`arm64` build on Apple Silicon and `amd64` on Intel Macs.

## How it works

```
 browser tab  ──  http://127.0.0.1:<port>/  ──►  macguest  ──►  .vmx on disk
   (page)          GET /          the page                (file dialog, read, write)
                   POST /api/pick | initial | save | ping
```

1. The helper listens on `127.0.0.1` only, on a free port, and makes a random
   64-character token for this run.
2. It serves the embedded page with two changes: a `<meta name="macguest">`
   tag holding the token, and `connect-src 'self'` added to the page's
   Content-Security-Policy so the page may call back to the helper. The copy on
   GitHub Pages has neither, so there it stays fully offline and works exactly as
   before.
3. The page sees the meta tag and switches to helper mode. Open, save and the
   initial file go through the JSON API. Everything else (parsing, staging, the
   diff) is the page's normal code.
4. The page pings every 15 seconds. When the pings stop, the helper quits.

The file dialog comes from a tool every desktop already has, because Go has no
portable file dialog without C code: AppleScript (`osascript`) on macOS, PowerShell
on Windows, `zenity` or `kdialog` on Linux. If neither Linux tool is installed,
pass the `.vmx` path on the command line instead.

What each dialog can do with the remembered file:

| Dialog              | Opens in last folder | Selects last file | Type preselected            |
|---------------------|----------------------|-------------------|-----------------------------|
| zenity (Linux)      | yes                  | yes               | yes                         |
| kdialog (Linux)     | yes                  | yes               | yes (first filter)          |
| PowerShell (Windows)| yes                  | name filled in    | yes (`FilterIndex = 1`)     |
| AppleScript (macOS) | yes                  | no                | only `.vmx` files are shown |

zenity 4 has two quirks the helper works around: given a folder (`dir/`) it
opens the folder's parent, and it leaves the type filter at "(None)". Given a
file path in the folder instead, it opens the right folder and selects the
first filter, so the helper always passes one (the last file, or a placeholder
name when there isn't one).

## Safety

The helper writes files, so it guards that path:

- **Loopback only.** Other machines can't connect.
- **Token on every API call.** The token is only in the served page, and other
  websites can't read that page (same-origin policy). The custom `X-OC4VM-Token`
  header also forces a CORS preflight, which the helper never approves.
- **Host header check.** Requests must be addressed to `127.0.0.1:<port>`. This
  stops DNS rebinding, where a malicious site points its own name at 127.0.0.1.
- **Saves only to files opened through the helper** (the dialog or the command
  line), never to an arbitrary path the page sends.
- **Refuses to save if the file changed on disk** since it was opened, e.g. if
  VMware rewrote it while the VM ran. Open it again and redo the change.
- **Warns when VMware has the VM open** (`<name>.vmx.lck` exists).
- **Atomic writes.** The helper writes a temporary file in the same folder, then
  renames it over the original, so a crash never leaves a half-written `.vmx`. The
  file's permissions are kept, and line endings are written exactly as the page
  produced them.
- **Refuses non-UTF-8 files**, which couldn't round-trip through JSON unchanged.

## Build

Needs Go 1.22 or later. From any OS:

```
./build.sh                                  # embeds web/macguest.html
./build.sh ../OC4VM-pages/macguest.html     # embeds the gh-pages copy
```

This runs the tests, then writes `dist/macguest-{darwin,linux,windows}-{amd64,arm64}`.
`CGO_ENABLED=0` makes them fully static, with no C toolchain needed for the cross
builds. Set `VERSION=1.0.0` to stamp a version.

`go test ./...` covers the security checks (token, Host, method, content type),
pick/open/save, backup, permissions, temp-file cleanup, the conflict and
not-opened refusals, non-UTF-8 and lock-file handling, the command-line file, the
idle clock, and remembering the last file (across runs, and where the dialog
starts when the file or its folder has gone).

## Files

```
main.go         flags, listener, browser launch, idle shutdown
server.go       page preparation, API, security checks, atomic save
desktop.go      default browser and native file dialog per OS
server_test.go  tests
web/            macguest.html (embedded at build time)
build.sh        tests + amd64/arm64 builds for macOS, Linux, Windows
```
