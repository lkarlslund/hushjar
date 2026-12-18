# Developing Hushjar

How the code is laid out, how to build and package it on each system, how
releases are made, and how to test against a Vaultwarden server.

## Layout

- `crates/hushjar-core`: crypto, API client, vault model, offline storage.
- `crates/hushjar-agent`: the OpenSSH agent.
- `crates/hushjar-daemon`: the daemon that owns the accounts (one worker
  thread each), its socket and the system keyring; see
  [daemon.md](daemon.md).
- `crates/hushjar-cli`: the `huja` command, a client of the daemon.
- `crates/hushjar`: the Slint desktop app, also a client of the daemon (or
  its host). UI files live in `crates/hushjar/ui`.

## Building and running

Requires Rust 1.95 or newer.

```sh
cargo run -p hushjar
cargo clippy --workspace --all-targets
cargo test --workspace
```

`HUSHJAR_DATA_DIR` overrides where accounts are stored. By default that is
`~/.local/share/hushjar` on Linux, `~/Library/Application Support/Hushjar` on
macOS, `%APPDATA%\Hushjar` on Windows and the app's private folder on
Android.

Windows narrower than 640 pixels, such as phones, show one pane at a time:
the tree, or the details with a back button, and the secondary top-bar
buttons move into a menu.

## Building on each system

Every system gets two downloads: `hushjar-…`, the app with `huja`, and
`huja-…`, the command line alone. `huja` runs the background service
itself and links no graphics libraries, so it suits servers. On Arch and
Ubuntu they are separate packages and the app depends on `huja`.

- **Linux:** needs the usual Slint libraries (fontconfig, xkbcommon, Wayland or
  X11, OpenGL/EGL headers) and libudev for security keys; see
  `.github/workflows/ci.yml` for the Debian package names.
  `scripts/package-linux.sh` builds a release and writes
  `dist/hushjar-<version>-linux-<arch>.tar.gz` and
  `dist/huja-<version>-linux-<arch>.tar.gz` (amd64 or arm64), laid out as a
  prefix; the huja one also holds `huja.service` as an example.
- **Ubuntu packages:** `scripts/package-deb.sh`, run on the Ubuntu release
  the package is for, writes `dist/hushjar-<version>-ubuntu<release>-<arch>.deb`
  and `dist/huja-<version>-ubuntu<release>-<arch>.deb` with cargo-deb
  (`cargo install cargo-deb`; the `[package.metadata.deb]` sections of
  `crates/hushjar` and `crates/hushjar-cli`). Releases carry packages for
  24.04 and 26.04 on amd64 and arm64. Install with
  `sudo apt install ./hushjar-….deb ./huja-….deb`, which also installs the
  polkit action for unlocking with system authentication. The huja
  package also installs the systemd user unit
  `packaging/systemd/huja.service` (the Arch `huja` package does too).
- **Arch Linux:** `scripts/package-arch.sh` packs the committed tree and runs
  makepkg on `packaging/arch/PKGBUILD` (a split package), writing
  `dist/hushjar-<version>-1-<arch>.pkg.tar.zst` and
  `dist/huja-<version>-1-<arch>.pkg.tar.zst`; install them with
  `sudo pacman -U`. Releases carry packages for x86_64 and aarch64 (built on
  Arch Linux ARM).
- **Windows:** needs the MSVC build tools (Visual Studio Build Tools with the
  C++ workload). `scripts/package-windows.ps1` writes
  `dist\hushjar-<version>-windows-<arch>.zip` and
  `dist\huja-<version>-windows-<arch>.zip` (amd64 or arm64); the icon and
  version are embedded in `hushjar.exe` by the build.
- **macOS:** needs the Xcode command line tools. `scripts/package-macos.sh`
  writes `dist/hushjar-<version>-macos-<arch>.zip` containing `Hushjar.app`
  and `dist/huja-<version>-macos-<arch>.zip` (with the launchd agent
  `packaging/macos/io.github.lkarlslund.huja.plist`), signed ad hoc only
  (Gatekeeper asks on first launch).
- **Android:** needs the Rust targets (`rustup target add aarch64-linux-android
  x86_64-linux-android`), an Android SDK with a platform and build tools, the
  NDK and a JDK. `scripts/build-android.sh` builds the app as a shared library
  for arm64-v8a and x86_64 (or the ABIs named) and writes
  `dist/hushjar-<version>-android-debug.apk`, without Gradle; `--release`
  makes an optimised build, signed with `$ANDROID_KEYSTORE` when set. Install
  it with `adb install -r <apk>`. Not on Android yet: the SSH agent, file
  dialogs (so import, export, file Sends, saving or adding attachments and
  importing SSH key files), opening attachments or websites in other apps,
  system authentication, the tray and other desktop services. To reach a Vaultwarden on the computer from the emulator, run
  `adb reverse tcp:18281 tcp:18281` and sign in to `http://127.0.0.1:18281`.
- `scripts/make-icons.sh` regenerates the committed `.ico`, `.icns` and Android
  launcher icons from `packaging/linux/io.github.lkarlslund.Hushjar.svg`.

## Versions and releases

Versions are `r<number of commits>`, such as `r0066`, from
`scripts/build-number`; the packaging scripts mark local builds `-local`
(and `-dirty` with uncommitted changes), and a plain `cargo build` says
`dev`. Package formats that need a number use the number alone (66). Twice a
day (00:17 and 12:17 UTC), if `main` has changed since the last release, the
rolling release workflow runs all of CI, builds every package above except
Android, and publishes them with `.sha256` files as a GitHub release named
after the version, with the commits since the last release as its
changelog. Run it by hand from the Actions tab to release sooner.

## Desktop entry for a development build

To show Hushjar with its name and icon in Linux desktops, build a release and
install its desktop entry for your user:

```sh
cargo build --release -p hushjar
scripts/install-desktop.sh            # --uninstall removes it
```

## SSH agent socket

The SSH agent listens on `$XDG_RUNTIME_DIR/hushjar/ssh-agent.sock` (macOS:
under `$TMPDIR`). Click the terminal icon in the top bar to copy the
`SSH_AUTH_SOCK` line. On Windows it serves the named pipe
`\\.\pipe\openssh-ssh-agent`, which Windows OpenSSH uses without any setting;
stop the "OpenSSH Authentication Agent" service first, or set
`HUSHJAR_SSH_AGENT_PIPE` to another pipe name.

## Daemon socket

The app and `huja` share a daemon per data folder; see [daemon.md](daemon.md).
A development build run with `HUSHJAR_DATA_DIR` gets a daemon and socket of
its own, so it never touches the installed app's accounts. Running
`cargo run -p hushjar-cli -- status` with the same `HUSHJAR_DATA_DIR`
reaches it.

## Testing against Vaultwarden

`tests/interop` has a pinned Vaultwarden for end-to-end tests with invented
accounts; see its README. To try the app with sample data, seed a demo account
into a separate data folder and run against it:

```sh
HUSHJAR_INTEROP=http://127.0.0.1:18281 HUSHJAR_SEED_DIR=/tmp/hushjar-demo \
  cargo test -p hushjar-core --test interop seed_demo_account -- --ignored --nocapture
HUSHJAR_DATA_DIR=/tmp/hushjar-demo cargo run -p hushjar
```

The demo account has folders, items of every type and an organisation,
Honeycomb Ltd, with the collections Shared, Engineering and
Engineering/Backend. The demo password is printed by the seeding test. `HUSHJAR_SEED_TAG=name`
starts the invented email with `name` instead of `demo`, and
`HUSHJAR_SEED_EMPTY=1` signs in without adding any items. To save screenshots of the
main states (only Hushjar's own window is captured):

```sh
HUSHJAR_DATA_DIR=/tmp/hushjar-demo HUSHJAR_SNAPSHOT_DIR=/tmp/hushjar-shots \
  HUSHJAR_SNAPSHOT_PASSWORD='hushjar demo password' cargo run -p hushjar --features snapshot
```
