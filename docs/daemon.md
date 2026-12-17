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
- **A service manager** can start `huja daemon` at login, so the SSH agent
  is there before anything runs `huja`: the systemd user unit
  `packaging/systemd/huja.service` (shipped in the huja packages, not
  enabled) and the launchd agent `packaging/macos/io.github.lkarlslund.huja.plist`,
  see "SSH agent without the app" in [cli.md](cli.md). Both restart the
  daemon only after a failure: `huja daemon` exits 0 on a stop that a client
  asked for (the app quitting, `huja stop-agent`, an upgrade) and also when
  a daemon already runs, so the manager neither fights those stops nor loops
  when `huja` or the app got there first. A daemon of another version held
  by an app, and a failure to listen, exit 1 and are retried (the systemd
  unit gives up after 5 tries in 5 minutes). A daemon started by `huja`
  rather than the manager is not in the unit: the unit shows inactive while
  it serves.
- **A second launch of the app** finds an app already connected (the
  welcome says so), asks it to show its window and ends. A terminal
  approver (`huja configure`) is no app: with only one connected, the app
  starts as usual.
- **Quitting the app** stops the daemon wherever it runs, locking every
  account, as quitting did before there was a daemon. `huja stop-agent` does
  the same from the command line.
- **Android and snapshot runs** keep the daemon to themselves, without a
  socket.

## Upgrades

The daemon, the app and `huja` must be the same version: their messages
change between versions without notice. Every connection therefore starts
with a handshake whose three frames never change:

1. The daemon: `{"hushjar": "<version>"}`.
2. The client: `{"hushjar": "<version>", "replace": "never" | "headless" | "always"}`.
3. The daemon: `{"same": true | false, "stopping": true | false}`.

Only when the versions match does the welcome follow. Otherwise the daemon
stops if the client asked it to (`stopping`), and the client starts a
daemon of its own version once the old one's socket is gone:

- **A newly started app** asks `always`: after an upgrade, launching the
  app replaces the old app or background daemon, whose accounts lock.
- **`huja`** asks `headless`: it replaces an old background daemon, but
  leaves an old app running and says to quit and start it again.
  `huja stop-agent` stops a daemon of any version.

Versions are the release number (`HUSHJAR_VERSION`, such as `r0088`);
builds without one are `dev` and all match each other.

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
| `Account { account, command }` | the worker's events; the empty account is this client's sign-in worker (see "Signing in" below) |
| `NewSignIn` | starts a fresh sign-in worker for this client |
| `CancelSecurityKey` | stops this client's wait for a security key |
| `Subscribe` | every account's state, replayed as events, then all changes; the client is an app from then on |
| `SubscribeApprover` | as `Subscribe`, without vaults, for a terminal approver (`huja configure`); see "Terminal approvers" below |
| `Show` | the subscribed app shows its window |
| `List` | `Items`: items (no secrets; those in the trash too, marked), folders, organisations and collections of the unlocked accounts |
| `Get { account, id }` | `Item`: one item with its secrets |
| `Sends` | `Sends`: the Sends of the unlocked accounts, without text, notes or keys |
| `GetSend { account, id }` | `Send`: one Send with its text and key |
| `Shutdown` | `Closing` to every client; the daemon stops |
| `ReloadSettings` | the SSH agent reads its settings again |
| `ChangeSetting(setting)` | `SettingsChanged` (or `Denied`): one setting the daemon reads is written to the settings file |
| `ForgetSshApprovals` | every "first time" SSH key asks again |
| `Answer { id, allow }` | the user's answer to an `Ask`; only an app or a terminal approver may answer, never a question about its own request |

Besides the answers, the daemon sends apps and terminal approvers
`SshStatus` when the SSH agent changes, `Ask` (or `SshUnlock`) when a
question waits for the user, `AskDone` when it no longer does, and
`SettingsChanged` when a client changed a setting (the app reads the file
again, so its next save keeps the change); a command-line client whose
request waits for the user's answer gets `Asking`.

## Terminal approvers

`huja configure` subscribes with `SubscribeApprover`. A terminal approver:

- hears every account's state (unlocked, locked, added, removed, and so
  on) with the vaults left out, `SshStatus`, `SettingsChanged` and the
  questions (`Ask`, `SshUnlock`, `AskDone`), and may `Answer` them, except
  a question about its own request, which is never put to it;
- is no app: the welcome's `app_running` leaves it out (so the app still
  starts), `Show` does not reach it, and the daemon's idle lock goes on;
- is the command line for its own requests: they pass the checks of
  "Command-line access" below, so its loosening settings changes need the
  app's or another approver's OK, or the master password typed into it.

When the last app or approver that could answer a question goes away, the
question is refused.

## Signing in

A sign-in command for a client's sign-in worker (`SignIn`,
`SendEmailCode`, `ResendNewDeviceCode`, `StartDeviceLogin`) that names no
device gets the device the daemon keeps for that server and email, made on
first use and kept until 10 minutes after its last use (or until the
sign-in succeeds; a daemon restart forgets it). New-device codes and
emailed two-step codes belong to the device that asked for them, so a
second `huja login` run, with the code the first one had sent, signs in as
the same device. The app names its device itself and is not affected.

When a client goes away, its security key wait is cancelled and a login
request it started for a saved account is dropped.

## Command-line access

Clients other than apps (`Subscribe`) are the command line, terminal
approvers too. With command-line
access off (Settings › Desktop, the `cli_access` preference; on by
default), `List`, `Get`, `Sends`, `GetSend`, item changes (save, trash,
restore, delete, archive, unarchive, move to an organisation, collections,
passkey removal), folder changes (new, rename, delete), the commands for
attachments (save, attach, delete), exports, imports (parsing the file
too: it may be encrypted with the account's key) and Sends (save, create
with a file, delete) are turned down, and so are `ChangeSetting` requests,
`NewSignIn` and these account commands: signing in (`SignIn`,
`SendEmailCode`, `ResendNewDeviceCode`, `StartDeviceLogin`,
`PollDeviceLogin`, `FinishDeviceLogin`), `UnlockWithPin`,
`AccountFingerprint`, `CheckLoginRequests`, `LogOut`, `Remove`, `SetPin`,
`RemovePin` and `AnswerLoginRequest`.

With it on, "Ask before huja uses an item" (`cli_ask`: `always` = never
ask, the default; `first`; `every`) decides whether `Get`, `GetSend`, item
and folder changes, those commands and the account changes `LogOut`,
`Remove`, `SetPin`, `RemovePin` and `AnswerLoginRequest` wait for the
user's OK in the app. The question names the item or the change ("huja
wants to log out (email)", "huja wants to approve a login from Linux at
192.0.2.4, fingerprint phrase …"), the account and the program that
asked, with what started it; a terminal approver may answer in place of the app.
"First time" remembers each item, or each kind of account change, until
its account locks. Without an app or approver other than the client
asking, a request that needs asking is turned down.

Signing in, unlocking with a PIN, the fingerprint phrase and the list of
login requests never ask: signing in and unlocking take the master
password, the PIN or another device's approval, and the other two hold no
secrets.

Typing the master password into `huja` vouches for the account: once
`huja` has unlocked it, signed it in, or checked the password of an
account the app had unlocked (`huja unlock` does this when the account
asks), the command line uses it without asking until it locks. So `huja`
works entirely over SSH, without the app. A PIN, or another device's
approval, does not vouch. `List` and `Sends` never ask: they have no
secrets.

Some requests from the command line are turned down whatever the
settings:

- **An export** goes ahead only when the same connection checked the
  account's master password (`VerifyPassword`) in the two minutes before,
  as the app asks for it before exporting; each check allows one export,
  and locking forgets it. An export of the personal vault is refused when
  an organisation's policy forbids it.
- **Saving a Send** is refused when a policy forbids Sends, or forbids
  hiding the email and the Send hides it.

`VerifyPassword` passes the gate unasked: typing the master password is
what vouches.

`ChangeSetting` from the command line follows its own rule, so that `huja`
cannot lift the approvals it is held to. A change that loosens the
protection (`cli_ask` or an SSH key's or the default SSH approval to fewer
questions, a longer "Lock after", the SSH agent switched on, a key offered
again) needs the user's OK in the app, whatever `cli_ask` says, unless
every unlocked account has been vouched for (and at least one is
unlocked). Without an app or another approver it is turned down. A change that tightens
(more questions, locking sooner, the agent or a key switched off,
command-line access off) goes ahead. An allowed settings change is never
remembered as "first time".

## Who hears what

The worker tags each event with the client whose command caused it. The
daemon then sends:

- **State changes** (unlocked, synced, locked, removed, policies, live
  status, PIN state) to every app and approver and to the client that
  asked.
- **Answers** (failures, two-step login steps, password checks, exports,
  imports, fingerprints) only to the client that asked, or to every app
  and approver when nobody asked (a background sync).
- **Vault changes a client made** (saved, changed, imported, Send saved,
  item actions) to that client as they are; the other apps and approvers
  get `Refreshed` with the new vault, so the app does not mistake `huja`'s
  save for the end of its own edit. A saved account signed in again gives
  the others `Unlocked`.

Clients other than apps (`huja`, terminal approvers) get events with the
vault left out: they ask for what they need with `List` and `Get`.

When a client's sign-in worker signs in, it becomes the account's worker
and the other apps and approvers get `AccountAdded`, followed by the
account's state.

## Syncing

A change made on this computer, in the app or with `huja`, is written to
the account's offline copy at once and goes to the server with a sync a
moment later (0.3 seconds after the last of a burst of changes, at most 2
seconds after the first), without anyone asking for a sync. When the server
cannot be reached the changes stay queued and the app shows them as
waiting; the worker tries again after 15 seconds, then waits twice as long
each time, up to 5 minutes, and says nothing about these failures. Any
other sync (a manual one, or one after the server announced a change) sends
them too. Locking stops the retries; the queued changes go up at the next
unlock.

The server's announcements of changes made elsewhere start a sync once the
server has been quiet for 2 seconds (at most 10 seconds after the first).

## Locking

With the app connected, the app locks: it knows when the user is active,
when the screen locks and when the computer sleeps. Without it, the daemon
locks every account once no client has asked for anything for the
"Lock after" time of the settings (an open `huja configure` that is not
used does not keep them unlocked) (15 minutes unless changed; "Only when
Hushjar quits" never locks). Organisation vault-timeout policies are only
applied by the app.

## SSH agent

When enabled, the SSH agent listens as soon as the daemon starts. If no
keys are available and an account is locked, a list or sign request opens
the app's unlock form (`SshUnlock`; `huja configure` offers to unlock an
account instead). Once keys are offered the daemon ends the question and
the request goes on. Concurrent requests wait up to one minute for keys.
Without the app or an approver, the agent only offers keys from already
unlocked accounts.

Each key, or the default, has one of
three modes: never ask, ask the first time (until the account locks), or
ask every time. The daemon puts questions to the apps and approvers
(`Ask`); without one, or when nobody answers within a minute, the request
is refused. A daemon without the app or `huja configure` therefore only
signs with "never ask" keys.

## Not yet

- Locking on screen lock and sleep is done by the app.
