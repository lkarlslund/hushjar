# The daemon

The accounts live in a daemon: it holds the sessions, one worker thread per
account, and serves clients. The desktop app and the `huja` command are both
clients, so `huja` works with or without the app, also on machines without a
desktop.

## Who runs it

- **The app** connects to the daemon for its data folder when one is
  running. Otherwise it runs the daemon in its own process and serves it on
  the socket, so `huja` reaches the same unlocked accounts.
- **`huja`** connects the same way. When nothing answers it starts
  `huja daemon`, a daemon without a window, in the background.
- **A second launch of the app** finds an app already connected (the
  welcome says so), asks it to show its window and ends.
- **Quitting the app** stops the daemon wherever it runs, locking every
  account, as quitting did before there was a daemon. `huja stop-agent` does
  the same from the command line.
- **Android and snapshot runs** keep the daemon to themselves, without a
  socket.

## The socket

- Linux and macOS: `$XDG_RUNTIME_DIR/hushjar/daemon.sock` (macOS falls back
  to `$TMPDIR`), in a folder only the user can open (mode 0700). On Linux
  the daemon also checks that the peer runs as the same user.
- Windows: the named pipe `\\.\pipe\hushjar-<user>-daemon`, which only its
  owner and the system may open.
- A data folder other than the usual one (`HUSHJAR_DATA_DIR`) gets its own
  daemon, `daemon-<hash of the folder>`, so a test folder never talks to
  the real one. `HUSHJAR_DAEMON_SOCKET` replaces the whole path.

Each message is a frame: its length as four bytes (big-endian), then the
message as JSON. Frames carry decrypted secrets; both sides wipe their
buffers after use.

## Messages

Requests (`hushjar_daemon::daemon::Request`):

| Request | Answer |
|---|---|
| (connecting) | `Welcome`: the accounts, whether each is unlocked, whether an app is connected |
| `Account { account, command }` | the worker's events; the empty account is this client's sign-in worker |
| `NewSignIn` | starts a fresh sign-in worker for this client |
| `CancelSecurityKey` | stops this client's wait for a security key |
| `Subscribe` | every account's state, replayed as events, then all changes |
| `Show` | the subscribed app shows its window |
| `List` | `Items`: items (no secrets) and folders of the unlocked accounts |
| `Get { account, id }` | `Item`: one item with its secrets |
| `Shutdown` | `Closing` to every client; the daemon stops |

`List` and `Get` answer `Denied` when command-line access is off
(Settings › Desktop › Command-line access, the `cli_access` preference; on
by default).

## Who hears what

The worker tags each event with the client whose command caused it. The
daemon then sends:

- **State changes** (unlocked, synced, locked, removed, policies, live
  status, PIN state) to every subscriber and to the client that asked.
- **Answers** (failures, two-step login steps, password checks, exports,
  imports, fingerprints) only to the client that asked, or to every
  subscriber when nobody asked (a background sync).
- **Vault changes a client made** (saved, changed, imported, Send saved,
  item actions) to that client as they are; the other subscribers get
  `Refreshed` with the new vault, so the app does not mistake `huja`'s save
  for the end of its own edit.

Clients that did not subscribe (`huja`) get events with the vault left out:
they ask for what they need with `List` and `Get`.

When a client's sign-in worker signs in, it becomes the account's worker
and the other subscribers get `AccountAdded`, followed by the account's
state.

## Locking

With the app connected, the app locks: it knows when the user is active,
when the screen locks and when the computer sleeps. Without it, the daemon
locks every account once no client has asked for anything for the
"Lock after" time of the settings (15 minutes unless changed; "Only when
Hushjar quits" never locks). Organisation vault-timeout policies are only
applied by the app.

## Not yet

- The SSH agent runs in the app, from the vaults it receives; a daemon
  without the app serves no SSH keys.
- Signing in to a new account needs the app.
- Locking on screen lock and sleep is done by the app.
