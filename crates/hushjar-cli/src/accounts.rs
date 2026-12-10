//! Accounts on the command line: adding one or signing one in again
//! (`huja login`), logging out, removing an account, its fingerprint
//! phrase, PINs, unlocking from standard input, and other devices' login
//! requests.
//!
//! Signing in follows the app's form (`crates/hushjar/src/app/sign_in.rs`):
//! the master password, then a two-step login or a new-device code when the
//! server asks for one. On a terminal huja asks for what is missing; without
//! one it stops and names the flag to add. Separate runs continue one
//! sign-in: a sign-in that names no device gets the one the daemon keeps for
//! its server and email (`SIGN_IN_DEVICE_KEPT`).

use std::cell::Cell;
use std::io::Write;
use std::time::{Duration, Instant};

use hushjar_core::api::{AuthRequest, Server, TwoFactorChallenge, TwoFactorProvider};
use hushjar_core::store::Profile;
use hushjar_core::webauthn::Cancel;
use hushjar_daemon::daemon::{AccountInfo, Request};
use hushjar_daemon::worker::{Command, Event, Second, SignInRequest};
use zeroize::Zeroizing;

use crate::Error;
use crate::args::{Cmd, Parsed, Spec};
use crate::commands::{self, Ctx, Tried};
use crate::conn::{Conn, SLOW};

/// How long a question the daemon answers at once may take.
const QUICK: Duration = Duration::from_secs(15);
/// How long to wait for a touch of the security key.
const KEY_WAIT: Duration = Duration::from_secs(180);
/// How long to wait for another device to approve a login.
pub const DEVICE_WAIT: Duration = Duration::from_secs(300);
/// How often to ask whether another device approved.
const POLL_EVERY: Duration = Duration::from_secs(3);
/// How long fetching other devices' login requests may take.
const REQUESTS_WAIT: Duration = Duration::from_secs(30);
/// The shortest PIN, as in the app.
const MIN_PIN_CHARS: usize = 4;

const NEEDS_ACCOUNT: &str =
    "login needs --server and --email, or --account for an account added before";
const NEEDS_PASSWORD: &str = "login needs the master password: add --password-stdin and pipe it in";
const CODE_REJECTED: &str = "the two-step login code was not accepted";
const KEY_REJECTED: &str = "the security key was not accepted";
const DEVICE_CODE_REJECTED: &str = "the new-device code was not accepted";
const UNSUPPORTED: &str = "this account uses a two-step login method huja does not support";
const NO_KEY_DETAILS: &str = "the server sent no security key details (Vaultwarden offers \
     security keys only when its DOMAIN is a host name)";
const NOT_APPROVED: &str = "no device approved the login within 5 minutes";

/// A two-step login method that takes a typed code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Authenticator,
    Email,
    YubiKey,
}

impl Method {
    fn parse(text: &str) -> Result<Method, Error> {
        Ok(match text.trim().to_ascii_lowercase().as_str() {
            "authenticator" | "totp" | "app" => Method::Authenticator,
            "email" => Method::Email,
            "yubikey" => Method::YubiKey,
            other => {
                return Err(Error::msg(format!(
                    "unknown two-step login method '{other}'; use authenticator, email or yubikey"
                )));
            }
        })
    }

    fn of(provider: TwoFactorProvider) -> Option<Method> {
        match provider {
            TwoFactorProvider::Authenticator => Some(Method::Authenticator),
            TwoFactorProvider::Email => Some(Method::Email),
            TwoFactorProvider::YubiKey => Some(Method::YubiKey),
            _ => None,
        }
    }

    fn provider(self) -> TwoFactorProvider {
        match self {
            Method::Authenticator => TwoFactorProvider::Authenticator,
            Method::Email => TwoFactorProvider::Email,
            Method::YubiKey => TwoFactorProvider::YubiKey,
        }
    }

    /// Its name for `--method`.
    fn name(self) -> &'static str {
        match self {
            Method::Authenticator => "authenticator",
            Method::Email => "email",
            Method::YubiKey => "yubikey",
        }
    }

    fn prompt(self) -> &'static str {
        match self {
            Method::Authenticator => "Code from your authenticator app: ",
            Method::Email => "Code from the email: ",
            Method::YubiKey => "Touch your YubiKey: ",
        }
    }

    /// Codes are typed or pasted with spaces ("123 456"); a YubiKey's code
    /// is used as it is typed.
    fn clean(self, code: &str) -> String {
        match self {
            Method::YubiKey => code.trim().to_string(),
            _ => code.split_whitespace().collect(),
        }
    }
}

/// `huja login`'s options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Login {
    pub server: Option<String>,
    pub email: Option<String>,
    pub password_stdin: bool,
    pub code: Option<String>,
    pub method: Option<Method>,
    pub remember: bool,
    pub new_device_code: Option<String>,
    pub security_key: bool,
    pub approve_from_device: bool,
}

/// What `huja unlock` unlocks with, besides a master password typed on the
/// terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockWith {
    PasswordStdin,
    PinStdin,
    /// Asks for the PIN on the terminal.
    Pin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountCmd {
    Login(Login),
    Logout,
    RemoveAccount,
    Fingerprint,
    PinSet { stdin: bool, persist: bool },
    PinRemove,
    LoginRequests,
    AnswerLogin { id: String, approve: bool },
    Unlock(UnlockWith),
}

/// The options of this module's commands.
pub(crate) fn spec(command: &str) -> Option<Spec> {
    let none: &'static [&'static str] = &[];
    let plain = |args| Spec {
        values: none,
        flags: none,
        args,
    };
    Some(match command {
        "unlock" => Spec {
            values: none,
            flags: &["password-stdin", "pin-stdin", "pin"],
            args: (0, 0),
        },
        "login" => Spec {
            values: &["server", "email", "code", "method", "new-device-code"],
            flags: &[
                "password-stdin",
                "remember",
                "security-key",
                "approve-from-device",
            ],
            args: (0, 0),
        },
        "logout" | "remove-account" | "fingerprint" | "login-requests" => plain((0, 0)),
        "pin" => Spec {
            values: none,
            flags: &["pin-stdin", "persist"],
            args: (1, 1),
        },
        "approve-login" | "deny-login" => plain((1, 1)),
        _ => return None,
    })
}

fn login_options(p: &Parsed) -> Result<Login, Error> {
    let login = Login {
        server: p.value("server"),
        email: p.value("email"),
        password_stdin: p.flag("password-stdin"),
        code: p.value("code"),
        method: p
            .value("method")
            .as_deref()
            .map(Method::parse)
            .transpose()?,
        remember: p.flag("remember"),
        new_device_code: p.value("new-device-code"),
        security_key: p.flag("security-key"),
        approve_from_device: p.flag("approve-from-device"),
    };
    if login.security_key && (login.code.is_some() || login.method.is_some()) {
        return Err(Error::msg(
            "use either --security-key or --code and --method, not both",
        ));
    }
    if login.approve_from_device && (login.password_stdin || login.new_device_code.is_some()) {
        return Err(Error::msg(
            "--approve-from-device takes no password and no new-device code",
        ));
    }
    if login.code.as_deref().is_some_and(|c| c.trim().is_empty()) {
        return Err(Error::msg("--code is empty"));
    }
    Ok(login)
}

/// Parses this module's commands; `p` has been checked against [`spec`].
pub(crate) fn parse(command: &str, p: &Parsed) -> Result<Cmd, Error> {
    let cmd = match command {
        "unlock" => {
            let chosen: Vec<UnlockWith> = [
                ("password-stdin", UnlockWith::PasswordStdin),
                ("pin-stdin", UnlockWith::PinStdin),
                ("pin", UnlockWith::Pin),
            ]
            .into_iter()
            .filter(|(flag, _)| p.flag(flag))
            .map(|(_, with)| with)
            .collect();
            match chosen.as_slice() {
                [] => return Ok(Cmd::Unlock),
                [with] => AccountCmd::Unlock(*with),
                _ => {
                    return Err(Error::msg(
                        "choose one of --password-stdin, --pin-stdin and --pin",
                    ));
                }
            }
        }
        "login" => AccountCmd::Login(login_options(p)?),
        "logout" => AccountCmd::Logout,
        "remove-account" => AccountCmd::RemoveAccount,
        "fingerprint" => AccountCmd::Fingerprint,
        "login-requests" => AccountCmd::LoginRequests,
        "pin" => match p.args[0].as_str() {
            "set" => AccountCmd::PinSet {
                stdin: p.flag("pin-stdin"),
                persist: p.flag("persist"),
            },
            "remove" if p.flag("pin-stdin") || p.flag("persist") => {
                return Err(Error::msg("pin remove takes no options"));
            }
            "remove" => AccountCmd::PinRemove,
            other => {
                return Err(Error::msg(format!(
                    "unknown pin command '{other}'; use pin set or pin remove"
                )));
            }
        },
        "approve-login" | "deny-login" => AccountCmd::AnswerLogin {
            id: p.args[0].clone(),
            approve: command == "approve-login",
        },
        _ => return Ok(Cmd::Help),
    };
    Ok(Cmd::Account(cmd))
}

pub fn run(ctx: &Ctx, cmd: &AccountCmd, out: &mut impl Write) -> Result<(), Error> {
    match cmd {
        AccountCmd::Login(options) => login(ctx, options, out),
        AccountCmd::Logout => logout(ctx),
        AccountCmd::RemoveAccount => remove_account(ctx),
        AccountCmd::Fingerprint => fingerprint(ctx, out),
        AccountCmd::PinSet { stdin, persist } => pin_set(ctx, *stdin, *persist),
        AccountCmd::PinRemove => pin_remove(ctx),
        AccountCmd::LoginRequests => login_requests(ctx, out),
        AccountCmd::AnswerLogin { id, approve } => answer_login(ctx, id, *approve),
        AccountCmd::Unlock(with) => unlock_with(ctx, *with),
    }
}

/// The first line of standard input, for `flag`.
fn stdin_secret(ctx: &Ctx, flag: &str, what: &str) -> Result<Zeroizing<String>, Error> {
    if ctx.interactive {
        return Err(Error::msg(format!("{flag} needs the {what} piped in")));
    }
    let text = (ctx.stdin)()?;
    let line = text.lines().next().unwrap_or_default();
    if line.is_empty() {
        return Err(Error::msg(format!("no {what} on standard input")));
    }
    Ok(Zeroizing::new(line.to_string()))
}

/// Asks on the terminal, without echo. Only when standard input is one.
fn ask(ctx: &Ctx, prompt: &str) -> Result<Zeroizing<String>, Error> {
    (ctx.prompt)(prompt).map_err(|e| Error::msg(format!("cannot ask on the terminal ({e})")))
}

/// What a logged-out account that needs more than its password is told.
fn needs_login(email: &str) -> String {
    format!(
        "{email} is logged out and needs more than the password to sign in again: \
         run huja login --account {email}"
    )
}

/// The one account `--account` picks, or the only one.
fn one_account(ctx: &Ctx, conn: &Conn) -> Result<AccountInfo, Error> {
    if conn.accounts.is_empty() {
        return Err(Error::msg("no accounts; add one with huja login"));
    }
    match commands::select(&conn.accounts, ctx.account.as_deref())?.as_slice() {
        [one] => Ok(one.clone()),
        _ if ctx.account.is_some() => Err(Error::msg(
            "--account matches several accounts; use the email or the ID",
        )),
        _ => Err(Error::msg(
            "there are several accounts; choose one with --account",
        )),
    }
}

/// The saved account a login is for, if any: the one `--account` names
/// (it must agree with `--server` and `--email`), or the one with that
/// server and email.
fn saved_account(
    accounts: &[AccountInfo],
    spec: Option<&str>,
    options: &Login,
) -> Result<Option<AccountInfo>, Error> {
    let server = options
        .server
        .as_deref()
        .map(Server::parse)
        .transpose()
        .map_err(|e| Error::msg(format!("--server: {e}")))?;
    let email = options.email.as_deref().map(str::trim);
    let same = |a: &AccountInfo| {
        server
            .as_ref()
            .is_none_or(|s| s.api.eq_ignore_ascii_case(&a.profile.server.api))
            && email.is_none_or(|e| e.eq_ignore_ascii_case(&a.profile.email))
    };
    if let Some(spec) = spec {
        let chosen = commands::select(accounts, Some(spec))?;
        let [one] = chosen.as_slice() else {
            return Err(Error::msg(format!(
                "'{spec}' matches several accounts; use the email or the ID"
            )));
        };
        if !same(one) {
            return Err(Error::msg(format!(
                "--server and --email do not match the account {}",
                one.profile.email
            )));
        }
        return Ok(Some(one.clone()));
    }
    if server.is_none() || email.is_none() {
        return Ok(None);
    }
    Ok(accounts.iter().find(|a| same(a)).cloned())
}

/// `huja login`: adds an account, or signs a saved one in again, and prints
/// its `status` line.
fn login(ctx: &Ctx, options: &Login, out: &mut impl Write) -> Result<(), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    let saved = saved_account(&conn.accounts, ctx.account.as_deref(), options)?;
    let (server, email) = match &saved {
        Some(a) => (a.profile.server.clone(), a.profile.email.clone()),
        None => {
            let (Some(server), Some(email)) = (&options.server, &options.email) else {
                return Err(Error::msg(NEEDS_ACCOUNT));
            };
            let server = Server::parse(server).map_err(|e| Error::msg(format!("--server: {e}")))?;
            let email = email.trim();
            if !email.contains('@') {
                return Err(Error::msg(format!(
                    "--email: '{email}' is not an email address"
                )));
            }
            (server, email.to_string())
        }
    };
    let target = saved
        .as_ref()
        .map(|a| a.profile.id.clone())
        .unwrap_or_default();
    if target.is_empty() {
        conn.send(Request::NewSignIn);
    }
    let flow = Flow {
        ctx,
        conn: &conn,
        target,
        server,
        email,
        options,
        emailed: Cell::new(false),
    };
    let profile = if options.approve_from_device {
        flow.device_login()?
    } else {
        let password = if options.password_stdin {
            stdin_secret(ctx, "--password-stdin", "master password")?
        } else if ctx.interactive {
            ask(
                ctx,
                &format!(
                    "Master password for {} ({}): ",
                    flow.email, flow.server.name
                ),
            )?
        } else {
            return Err(Error::msg(NEEDS_PASSWORD));
        };
        if password.is_empty() {
            return Err(Error::msg("no password given"));
        }
        flow.password_sign_in(password, None)?
    };
    writeln!(out, "{}\t{}\tunlocked", profile.email, profile.server.name)?;
    Ok(())
}

/// `huja unlock` found a logged-out account that needs a two-step login or
/// a new-device code: on a terminal, go on signing in with its password.
pub(crate) fn sign_in_again(
    ctx: &Ctx,
    conn: &Conn,
    account: &AccountInfo,
    challenge: Option<Box<TwoFactorChallenge>>,
    password: Zeroizing<String>,
) -> Result<(), Error> {
    if !ctx.interactive {
        return Err(Error::msg(needs_login(&account.profile.email)));
    }
    let options = Login::default();
    let flow = Flow {
        ctx,
        conn,
        target: account.profile.id.clone(),
        server: account.profile.server.clone(),
        email: account.profile.email.clone(),
        options: &options,
        emailed: Cell::new(false),
    };
    let first = match challenge {
        Some(challenge) => Event::TwoFactorRequired { challenge },
        None => Event::NewDeviceRequired,
    };
    flow.password_sign_in(password, Some(first)).map(|_| ())
}

/// What a sign-in attempt carried as its second step.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sent {
    Code(Method),
    Key,
}

/// One sign-in, for a new account (the connection's sign-in worker) or a
/// saved one (its own worker).
struct Flow<'a> {
    ctx: &'a Ctx,
    conn: &'a Conn,
    /// The saved account's local ID, or empty for a new account.
    target: String,
    server: Server,
    email: String,
    options: &'a Login,
    /// Whether an email code was asked for already.
    emailed: Cell<bool>,
}

/// Why the second step is missing, for a script: the flags to add.
fn two_step_needed(methods: &[Method], key: bool) -> String {
    let mut message = String::from("two-step login needed");
    if !methods.is_empty() {
        let names: Vec<&str> = methods.iter().map(|m| m.name()).collect();
        message.push_str(&format!(": add --code CODE --method {}", names.join("|")));
        if methods.contains(&Method::Email) {
            message.push_str(" (--method email alone has the code emailed first)");
        }
        if key {
            message.push_str(", or --security-key");
        }
    } else if key {
        message.push_str(": add --security-key");
    }
    message
}

/// The method to use when none was chosen, by the app's order of
/// preference: YubiKey, authenticator app, email.
fn preferred(methods: &[Method]) -> Option<Method> {
    [Method::YubiKey, Method::Authenticator, Method::Email]
        .into_iter()
        .find(|m| methods.contains(m))
}

impl Flow<'_> {
    fn send(&self, command: Command) {
        self.conn.command(&self.target, command);
    }

    /// The next event that moves the sign-in on.
    fn outcome(&self, timeout: Duration) -> Result<Event, Error> {
        self.conn.wait(&self.target, timeout, "sign in", |event| {
            matches!(
                event,
                Event::SignedIn { .. }
                    | Event::TwoFactorRequired { .. }
                    | Event::NewDeviceRequired
                    | Event::EmailSent
                    | Event::Failed { .. }
                    | Event::DeviceLoginStarted { .. }
                    | Event::DeviceLoginWaiting
                    | Event::DeviceLoginEnded { .. }
            )
            .then_some(Ok(event))
        })
    }

    /// The code given with `--code` and `--method` (authenticator unless
    /// said otherwise).
    fn given_code(&self) -> Option<(Second, Sent)> {
        let code = self.options.code.as_deref()?;
        let method = self.options.method.unwrap_or(Method::Authenticator);
        Some((
            Second::Code(method.provider(), method.clean(code), self.options.remember),
            Sent::Code(method),
        ))
    }

    /// Has the server email a two-step login code (only with a password).
    fn send_email_code(&self, password: &Zeroizing<String>) -> Result<(), Error> {
        self.send(Command::SendEmailCode {
            server: self.server.clone(),
            email: self.email.clone(),
            password: password.clone(),
            device: None,
        });
        match self.outcome(SLOW)? {
            Event::EmailSent => {
                self.emailed.set(true);
                Ok(())
            }
            Event::Failed { message } => Err(Error::msg(format!(
                "could not have the code emailed: {message}"
            ))),
            _ => Err(Error::msg("could not have the code emailed")),
        }
    }

    /// The second step for `challenge`: the method chosen (or the best one
    /// on a terminal), its code asked for, or the security key.
    fn second_factor(
        &self,
        challenge: &TwoFactorChallenge,
        chosen: Option<Method>,
        password: Option<&Zeroizing<String>>,
    ) -> Result<(Second, Sent), Error> {
        let supported: Vec<TwoFactorProvider> = challenge
            .providers
            .iter()
            .copied()
            .filter(|p| p.supported())
            .collect();
        if supported.is_empty() {
            return Err(Error::msg(UNSUPPORTED));
        }
        let methods: Vec<Method> = supported.iter().filter_map(|p| Method::of(*p)).collect();
        let has_key = supported.contains(&TwoFactorProvider::WebAuthn);
        let interactive = self.ctx.interactive;
        if self.options.security_key || chosen.is_none() && methods.is_empty() && interactive {
            if !has_key {
                return Err(Error::msg(
                    "this account has no security key for two-step login",
                ));
            }
            let options = challenge
                .webauthn_options()
                .cloned()
                .ok_or_else(|| Error::msg(NO_KEY_DETAILS))?;
            eprintln!("huja: touch your security key");
            return Ok((
                Second::SecurityKey {
                    options,
                    remember: self.options.remember,
                    cancel: Cancel::new(),
                },
                Sent::Key,
            ));
        }
        let method = match chosen {
            Some(method) if methods.contains(&method) => method,
            Some(method) => {
                let names: Vec<&str> = methods.iter().map(|m| m.name()).collect();
                return Err(Error::msg(format!(
                    "this account has no {} two-step login; it has {}",
                    method.name(),
                    if names.is_empty() {
                        "a security key".to_string()
                    } else {
                        names.join(", ")
                    }
                )));
            }
            None if !interactive => return Err(Error::msg(two_step_needed(&methods, has_key))),
            None => {
                let method = preferred(&methods).ok_or_else(|| Error::msg(UNSUPPORTED))?;
                if methods.len() > 1 {
                    eprintln!(
                        "huja: two-step login with {} (choose another with --method)",
                        method.name()
                    );
                }
                method
            }
        };
        if method == Method::Email && !self.emailed.get() {
            let hint = challenge
                .email_hint()
                .map_or_else(|| self.email.clone(), str::to_string);
            match password {
                Some(password) => {
                    self.send_email_code(password)?;
                    if !interactive {
                        return Err(Error::msg(format!(
                            "a two-step login code was emailed to {hint}: run again within \
                             10 minutes with --code CODE --method email"
                        )));
                    }
                    eprintln!("huja: a two-step login code was emailed to {hint}");
                }
                // A login approved from another device has no password to
                // ask for the email with; the server may have sent it.
                None if !interactive => {
                    return Err(Error::msg(
                        "two-step login needed: add --code CODE --method email",
                    ));
                }
                None => {}
            }
        } else if !interactive {
            return Err(Error::msg(format!(
                "two-step login needed: add --code CODE --method {}",
                method.name()
            )));
        }
        let code = method.clean(&ask(self.ctx, method.prompt())?);
        if code.is_empty() {
            return Err(Error::msg("no code given"));
        }
        Ok((
            Second::Code(method.provider(), code, self.options.remember),
            Sent::Code(method),
        ))
    }

    /// Signs in with the master password, then whatever the server asks
    /// for. `next` is an answer already in hand (from `huja unlock`).
    fn password_sign_in(
        &self,
        password: Zeroizing<String>,
        mut next: Option<Event>,
    ) -> Result<Profile, Error> {
        let interactive = self.ctx.interactive;
        let mut second = if next.is_none() {
            self.given_code()
        } else {
            None
        };
        let mut chosen = self.options.method;
        let mut device_code = self
            .options
            .new_device_code
            .as_deref()
            .map(|c| c.split_whitespace().collect::<String>());
        let mut sent = None;
        let mut tries = 0;
        let mut challenge_seen: Option<Box<TwoFactorChallenge>> = None;
        loop {
            let event = match next.take() {
                Some(event) => event,
                None => {
                    let (step, kind) = second.take().unzip();
                    sent = kind;
                    self.send(Command::SignIn(Box::new(SignInRequest {
                        server: self.server.clone(),
                        email: self.email.clone(),
                        password: password.clone(),
                        second: step,
                        new_device_code: device_code.clone(),
                        device: None,
                    })));
                    if sent == Some(Sent::Key) {
                        let answer = self.outcome(KEY_WAIT);
                        if answer.is_err() {
                            self.conn.send(Request::CancelSecurityKey);
                        }
                        answer?
                    } else {
                        self.outcome(SLOW)?
                    }
                }
            };
            // Some servers (Vaultwarden) turn a wrong code down with an
            // error instead of asking again: on a terminal, ask again.
            let (event, said) = match (event, &sent, &challenge_seen) {
                (Event::Failed { message }, Some(Sent::Code(_)), Some(challenge))
                    if interactive && tries < 2 =>
                {
                    eprintln!("huja: {message}");
                    let challenge = challenge.clone();
                    (Event::TwoFactorRequired { challenge }, true)
                }
                (event, _, _) => (event, false),
            };
            match event {
                Event::SignedIn { profile, .. } => return Ok(*profile),
                Event::Failed { message } => return Err(Error::msg(message)),
                Event::TwoFactorRequired { challenge } => {
                    match sent {
                        Some(Sent::Key) => return Err(Error::msg(KEY_REJECTED)),
                        Some(Sent::Code(method)) => {
                            tries += 1;
                            if !interactive || tries >= 3 {
                                return Err(Error::msg(CODE_REJECTED));
                            }
                            if !said {
                                eprintln!("huja: that code was not accepted");
                            }
                            chosen = Some(method);
                        }
                        None => {}
                    }
                    second = Some(self.second_factor(&challenge, chosen, Some(&password))?);
                    challenge_seen = Some(challenge);
                }
                Event::NewDeviceRequired => {
                    if device_code.is_some() {
                        tries += 1;
                        if !interactive || tries >= 3 {
                            return Err(Error::msg(DEVICE_CODE_REJECTED));
                        }
                        eprintln!("huja: that code was not accepted");
                    } else if !interactive {
                        return Err(Error::msg(format!(
                            "new device: a code to confirm it was emailed to {}: run again \
                             within 10 minutes with --new-device-code CODE",
                            self.email
                        )));
                    } else {
                        eprintln!(
                            "huja: a code to confirm this new device was emailed to {}",
                            self.email
                        );
                    }
                    let code: String = ask(self.ctx, "Code from the email: ")?
                        .split_whitespace()
                        .collect();
                    if code.is_empty() {
                        return Err(Error::msg("no code given"));
                    }
                    device_code = Some(code);
                    sent = None;
                }
                _ => return Err(Error::msg("the sign-in stopped unexpectedly")),
            }
        }
    }

    /// Logs in with another device's approval, then whatever two-step
    /// login the server asks for.
    fn device_login(&self) -> Result<Profile, Error> {
        self.send(Command::StartDeviceLogin {
            server: self.server.clone(),
            email: self.email.clone(),
            device: None,
        });
        let phrase = match self.outcome(SLOW)? {
            Event::DeviceLoginStarted { phrase } => phrase,
            Event::Failed { message } | Event::DeviceLoginEnded { message } => {
                return Err(Error::msg(message));
            }
            _ => return Err(Error::msg("the login request did not start")),
        };
        eprintln!(
            "huja: approve this login on a device signed in to {}; it must show the \
             fingerprint phrase: {phrase}",
            self.email
        );
        let deadline = Instant::now() + DEVICE_WAIT;
        let mut chosen = self.options.method;
        let mut given = self.given_code();
        let mut sent: Option<Sent> = None;
        let mut tries = 0;
        let mut next: Option<Event> = None;
        loop {
            if Instant::now() >= deadline {
                self.send(Command::CancelDeviceLogin);
                return Err(Error::msg(NOT_APPROVED));
            }
            let event = match next.take() {
                Some(event) => event,
                None => {
                    self.send(Command::PollDeviceLogin);
                    self.outcome(SLOW)?
                }
            };
            match event {
                Event::SignedIn { profile, .. } => return Ok(*profile),
                Event::DeviceLoginEnded { message } => return Err(Error::msg(message)),
                Event::DeviceLoginWaiting => std::thread::sleep(POLL_EVERY),
                // After the approval: a wrong code, or another failure.
                Event::Failed { message } if sent.is_some() => {
                    return Err(Error::msg(message));
                }
                // A network hiccup while polling: keep waiting, as the app does.
                Event::Failed { .. } => std::thread::sleep(POLL_EVERY),
                Event::TwoFactorRequired { challenge } => {
                    match sent {
                        Some(Sent::Key) => return Err(Error::msg(KEY_REJECTED)),
                        Some(Sent::Code(method)) => {
                            tries += 1;
                            if !self.ctx.interactive || tries >= 3 {
                                return Err(Error::msg(CODE_REJECTED));
                            }
                            eprintln!("huja: that code was not accepted");
                            chosen = Some(method);
                        }
                        None => {}
                    }
                    let (second, kind) = match given.take() {
                        Some(given) => given,
                        None => self.second_factor(&challenge, chosen, None)?,
                    };
                    sent = Some(kind);
                    self.send(Command::FinishDeviceLogin {
                        server: self.server.clone(),
                        second: Some(second),
                    });
                    let wait = if kind == Sent::Key { KEY_WAIT } else { SLOW };
                    let answer = self.outcome(wait);
                    if answer.is_err() && kind == Sent::Key {
                        self.conn.send(Request::CancelSecurityKey);
                    }
                    next = Some(answer?);
                }
                _ => {}
            }
        }
    }
}

/// `huja unlock --password-stdin`, `--pin-stdin` or `--pin`: one account.
fn unlock_with(ctx: &Ctx, with: UnlockWith) -> Result<(), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    if conn.accounts.is_empty() {
        return Err(Error::msg("no accounts; add one with huja login"));
    }
    let chosen = commands::select(&conn.accounts, ctx.account.as_deref())?;
    // A PIN unlocks; only a master password vouches for an unlocked account.
    let pin = with != UnlockWith::PasswordStdin;
    let waiting: Vec<&AccountInfo> = chosen
        .iter()
        .filter(|a| !a.unlocked || a.asks && !pin)
        .collect();
    let account = match waiting.as_slice() {
        [] => return Ok(()),
        [one] => *one,
        _ => {
            return Err(Error::msg(
                "several accounts are locked; choose one with --account",
            ));
        }
    };
    let email = &account.profile.email;
    let secret = match with {
        UnlockWith::PasswordStdin => stdin_secret(ctx, "--password-stdin", "master password")?,
        UnlockWith::PinStdin => stdin_secret(ctx, "--pin-stdin", "PIN")?,
        UnlockWith::Pin if ctx.interactive => ask(ctx, &format!("PIN for {email}: "))?,
        UnlockWith::Pin => {
            return Err(Error::msg(
                "--pin asks on a terminal; use --pin-stdin in scripts",
            ));
        }
    };
    if !pin {
        return match commands::try_password(&conn, account, secret)? {
            Tried::Unlocked => Ok(()),
            Tried::Refused(message) => {
                Err(Error::msg(format!("could not unlock {email}: {message}")))
            }
            Tried::NeedsSignIn { .. } => Err(Error::msg(needs_login(email))),
        };
    }
    let id = &account.profile.id;
    conn.command(id, Command::UnlockWithPin { pin: secret });
    conn.wait(id, SLOW, "unlock", |event| match event {
        Event::Unlocked { .. } => Some(Ok(())),
        Event::Failed { message } => Some(Err(Error::msg(format!(
            "could not unlock {email}: {message}"
        )))),
        _ => None,
    })
}

/// `huja logout`: locks the chosen accounts and forgets their offline
/// copies; the next unlock signs in online.
fn logout(ctx: &Ctx) -> Result<(), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    for account in commands::select(&conn.accounts, ctx.account.as_deref())? {
        let id = &account.profile.id;
        conn.command(id, Command::LogOut);
        conn.wait(id, SLOW, "log out", |event| match event {
            Event::Locked => Some(Ok(())),
            Event::Failed { message } => Some(Err(Error::msg(format!(
                "{}: {message}",
                account.profile.email
            )))),
            _ => None,
        })?;
    }
    Ok(())
}

/// `huja remove-account`: forgets an account on this computer. With more
/// than one account, it must be named.
fn remove_account(ctx: &Ctx) -> Result<(), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    if conn.accounts.len() > 1 && ctx.account.is_none() {
        return Err(Error::msg(
            "there are several accounts; name the one to remove with --account",
        ));
    }
    let account = one_account(ctx, &conn)?;
    let id = &account.profile.id;
    conn.command(id, Command::Remove);
    conn.wait(id, SLOW, "remove the account", |event| match event {
        Event::Removed => Some(Ok(())),
        Event::Failed { message } => Some(Err(Error::msg(message))),
        _ => None,
    })
}

/// The one unlocked account a command works on.
fn one_unlocked(ctx: &Ctx) -> Result<(Conn, AccountInfo), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    let account = one_account(ctx, &conn)?;
    if !account.unlocked {
        return Err(Error::msg(format!(
            "{} is locked; run huja unlock",
            account.profile.email
        )));
    }
    Ok((conn, account))
}

/// `huja fingerprint`: the account's fingerprint phrase.
fn fingerprint(ctx: &Ctx, out: &mut impl Write) -> Result<(), Error> {
    let (conn, account) = one_unlocked(ctx)?;
    let id = &account.profile.id;
    conn.command(id, Command::AccountFingerprint);
    let phrase = conn.wait(
        id,
        QUICK,
        "find the fingerprint phrase",
        |event| match event {
            Event::AccountFingerprint { phrase } => Some(Ok(phrase)),
            Event::Failed { message } => Some(Err(Error::msg(message))),
            _ => None,
        },
    )?;
    if phrase.is_empty() {
        return Err(Error::msg(format!(
            "{} has no key pair, so no fingerprint phrase",
            account.profile.email
        )));
    }
    writeln!(out, "{phrase}")?;
    Ok(())
}

/// `huja pin set`: a PIN for unlocking the account, kept until the daemon
/// stops or, with `persist`, in the system keyring.
fn pin_set(ctx: &Ctx, stdin: bool, persist: bool) -> Result<(), Error> {
    let (conn, account) = one_unlocked(ctx)?;
    let email = &account.profile.email;
    let pin = if stdin {
        stdin_secret(ctx, "--pin-stdin", "PIN")?
    } else if ctx.interactive {
        let pin = ask(ctx, &format!("New PIN for {email}: "))?;
        if *ask(ctx, "The PIN again: ")? != *pin {
            return Err(Error::msg("the PINs differ"));
        }
        pin
    } else {
        return Err(Error::msg(
            "pin set needs the PIN: add --pin-stdin and pipe it in",
        ));
    };
    if pin.chars().count() < MIN_PIN_CHARS {
        return Err(Error::msg("use a PIN of 4 characters or more"));
    }
    let id = &account.profile.id;
    conn.command(id, Command::SetPin { pin, persist });
    let stored = conn.wait(id, SLOW, "set the PIN", |event| match event {
        Event::PinState { stored, held, .. } if stored || held => Some(Ok(stored)),
        Event::Failed { message } => Some(Err(Error::msg(message))),
        _ => None,
    })?;
    if persist && !stored {
        // Without a keyring the PIN works until the daemon stops; the
        // worker says why.
        let why = conn.wait(id, QUICK, "set the PIN", |event| match event {
            Event::Failed { message } => Some(Ok(message)),
            _ => None,
        });
        if let Ok(why) = why {
            eprintln!("huja: {why}");
        }
    }
    Ok(())
}

/// `huja pin remove`.
fn pin_remove(ctx: &Ctx) -> Result<(), Error> {
    let conn = Conn::open_or_start(ctx.socket()?)?;
    let account = one_account(ctx, &conn)?;
    let id = &account.profile.id;
    conn.command(id, Command::RemovePin);
    conn.wait(id, SLOW, "remove the PIN", |event| match event {
        Event::PinState { .. } => Some(Ok(())),
        Event::Failed { message } => Some(Err(Error::msg(message))),
        _ => None,
    })
}

/// Other devices' pending login requests for an unlocked account, with
/// their fingerprint phrases.
fn fetch_requests(conn: &Conn, account: &str) -> Result<Vec<(String, AuthRequest)>, Error> {
    conn.command(account, Command::CheckLoginRequests);
    conn.wait(
        account,
        REQUESTS_WAIT,
        "fetch the login requests (is the account online?)",
        |event| match event {
            Event::LoginRequests { requests } => Some(Ok(requests)),
            Event::Failed { message } => Some(Err(Error::msg(message))),
            _ => None,
        },
    )
}

/// A value on one tab-separated line.
fn cell(value: &str) -> String {
    value.replace(['\t', '\n', '\r'], " ")
}

/// `huja login-requests`: `ID PHRASE DEVICE IP CREATED ACCOUNT` per request.
fn login_requests(ctx: &Ctx, out: &mut impl Write) -> Result<(), Error> {
    let (conn, open) = commands::reading(ctx)?;
    let mut failed = false;
    for id in &open {
        let email = crate::output::account_name(&conn.accounts, id);
        match fetch_requests(&conn, id) {
            Ok(requests) => {
                for (phrase, request) in requests {
                    writeln!(
                        out,
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        cell(&request.id),
                        phrase,
                        cell(&request.device_type),
                        cell(&request.ip_address),
                        cell(&request.created),
                        email
                    )?;
                }
            }
            Err(Error::Msg(message)) => {
                eprintln!("huja: {email}: {message}");
                failed = true;
            }
            Err(Error::Quiet) => failed = true,
        }
    }
    if failed { Err(Error::Quiet) } else { Ok(()) }
}

/// `huja approve-login ID` and `huja deny-login ID`.
fn answer_login(ctx: &Ctx, wanted: &str, approve: bool) -> Result<(), Error> {
    let (conn, open) = commands::reading(ctx)?;
    let mut found = None;
    let mut problem = None;
    for id in &open {
        match fetch_requests(&conn, id) {
            Ok(requests) => {
                if let Some((_, request)) = requests
                    .into_iter()
                    .find(|(_, r)| r.id.eq_ignore_ascii_case(wanted.trim()))
                {
                    found = Some((id.clone(), request));
                    break;
                }
            }
            Err(e) => problem = Some(e),
        }
    }
    let Some((account, request)) = found else {
        return Err(problem.unwrap_or_else(|| {
            Error::msg(format!(
                "no login request {wanted}; see huja login-requests"
            ))
        }));
    };
    conn.command(
        &account,
        Command::AnswerLoginRequest {
            request: Box::new(request),
            approve,
        },
    );
    conn.wait(
        &account,
        SLOW,
        "answer the login request",
        |event| match event {
            Event::LoginRequestAnswered { .. } => Some(Ok(())),
            Event::Failed { message } => Some(Err(Error::msg(message))),
            _ => None,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Cmd, parse as parse_args};

    fn cmd(line: &str) -> Result<Cmd, Error> {
        let tokens: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse_args(&tokens).map(|a| a.cmd)
    }

    fn account(line: &str) -> AccountCmd {
        match cmd(line).unwrap() {
            Cmd::Account(cmd) => cmd,
            other => panic!("not an account command: {other:?}"),
        }
    }

    #[test]
    fn login_takes_its_options() {
        assert_eq!(
            account(
                "login --server vault.example.com --email a@b.c --password-stdin \
                 --code 123456 --method email --remember --new-device-code 99"
            ),
            AccountCmd::Login(Login {
                server: Some("vault.example.com".into()),
                email: Some("a@b.c".into()),
                password_stdin: true,
                code: Some("123456".into()),
                method: Some(Method::Email),
                remember: true,
                new_device_code: Some("99".into()),
                security_key: false,
                approve_from_device: false,
            })
        );
        assert_eq!(account("login"), AccountCmd::Login(Login::default()));
        assert!(matches!(
            account("--account a@b.c login --security-key"),
            AccountCmd::Login(Login {
                security_key: true,
                ..
            })
        ));
        assert!(matches!(
            account("login --method totp"),
            AccountCmd::Login(Login {
                method: Some(Method::Authenticator),
                ..
            })
        ));
        assert!(cmd("login --method sms").is_err());
        assert!(cmd("login --security-key --code 1").is_err());
        assert!(cmd("login --approve-from-device --password-stdin").is_err());
        assert!(cmd("login --approve-from-device --new-device-code 1").is_err());
        assert!(cmd("login --code=").is_err());
        assert!(cmd("login extra").is_err());
        assert!(cmd("login --password secret").is_err());
    }

    #[test]
    fn unlock_takes_one_secret_from_stdin_or_a_pin() {
        assert_eq!(cmd("unlock").unwrap(), Cmd::Unlock);
        assert_eq!(
            account("unlock --password-stdin"),
            AccountCmd::Unlock(UnlockWith::PasswordStdin)
        );
        assert_eq!(
            account("unlock --pin-stdin"),
            AccountCmd::Unlock(UnlockWith::PinStdin)
        );
        assert_eq!(account("unlock --pin"), AccountCmd::Unlock(UnlockWith::Pin));
        assert!(cmd("unlock --password-stdin --pin-stdin").is_err());
    }

    #[test]
    fn account_commands_and_their_arguments() {
        assert_eq!(account("logout"), AccountCmd::Logout);
        assert_eq!(account("remove-account"), AccountCmd::RemoveAccount);
        assert_eq!(account("fingerprint"), AccountCmd::Fingerprint);
        assert_eq!(account("login-requests"), AccountCmd::LoginRequests);
        assert_eq!(
            account("approve-login 1f2e"),
            AccountCmd::AnswerLogin {
                id: "1f2e".into(),
                approve: true
            }
        );
        assert_eq!(
            account("deny-login 1f2e"),
            AccountCmd::AnswerLogin {
                id: "1f2e".into(),
                approve: false
            }
        );
        assert!(cmd("approve-login").is_err());
        assert!(cmd("logout now").is_err());
        assert_eq!(
            account("pin set --pin-stdin --persist"),
            AccountCmd::PinSet {
                stdin: true,
                persist: true
            }
        );
        assert_eq!(account("pin remove"), AccountCmd::PinRemove);
        assert!(cmd("pin remove --persist").is_err());
        assert!(cmd("pin show").is_err());
        assert!(cmd("pin").is_err());
    }

    #[test]
    fn scripts_are_told_which_flags_to_add() {
        assert_eq!(
            two_step_needed(&[Method::Authenticator, Method::Email], false),
            "two-step login needed: add --code CODE --method authenticator|email \
             (--method email alone has the code emailed first)"
        );
        assert_eq!(
            two_step_needed(&[Method::YubiKey], true),
            "two-step login needed: add --code CODE --method yubikey, or --security-key"
        );
        assert_eq!(
            two_step_needed(&[], true),
            "two-step login needed: add --security-key"
        );
    }

    #[test]
    fn codes_lose_their_spaces_and_the_best_method_is_first() {
        assert_eq!(Method::Authenticator.clean(" 123 456 "), "123456");
        assert_eq!(Method::YubiKey.clean(" cccjgjgkhcbb "), "cccjgjgkhcbb");
        assert_eq!(
            preferred(&[Method::Email, Method::Authenticator]),
            Some(Method::Authenticator)
        );
        assert_eq!(preferred(&[]), None);
    }
}
