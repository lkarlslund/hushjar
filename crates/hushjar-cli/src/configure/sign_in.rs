//! Signing in from `huja configure`: the steps `huja login` takes, as a
//! form. A new account signs in with this connection's sign-in worker (the
//! empty account); a saved account that must sign in again (found when
//! unlocking) with its own worker.

use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use hushjar_core::api::{Server, TwoFactorChallenge, TwoFactorProvider};
use hushjar_core::store::Profile;
use hushjar_core::webauthn::Cancel;
use hushjar_daemon::daemon::Request;
use hushjar_daemon::worker::{Command, Event, Second, SignInRequest};
use zeroize::Zeroizing;

use super::state::{edit_text, secret};

/// How often to ask whether another device approved the login.
pub const POLL_EVERY: Duration = Duration::from_secs(3);
/// How long to wait for another device's approval.
pub const APPROVAL_WAIT: Duration = Duration::from_secs(300);

/// A second step the account may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Authenticator,
    Email,
    YubiKey,
    SecurityKey,
}

impl Method {
    pub fn label(self) -> &'static str {
        match self {
            Method::Authenticator => "Authenticator app",
            Method::Email => "Code by email",
            Method::YubiKey => "YubiKey",
            Method::SecurityKey => "Security key",
        }
    }

    fn of(provider: TwoFactorProvider) -> Option<Method> {
        match provider {
            TwoFactorProvider::Authenticator => Some(Method::Authenticator),
            TwoFactorProvider::Email => Some(Method::Email),
            TwoFactorProvider::YubiKey => Some(Method::YubiKey),
            TwoFactorProvider::WebAuthn => Some(Method::SecurityKey),
            TwoFactorProvider::Other(_) => None,
        }
    }

    fn provider(self) -> TwoFactorProvider {
        match self {
            Method::Authenticator => TwoFactorProvider::Authenticator,
            Method::Email => TwoFactorProvider::Email,
            Method::YubiKey => TwoFactorProvider::YubiKey,
            Method::SecurityKey => TwoFactorProvider::WebAuthn,
        }
    }

    /// The app's order of preference, as `huja login` picks.
    fn rank(self) -> u8 {
        match self {
            Method::YubiKey => 0,
            Method::Authenticator => 1,
            Method::Email => 2,
            Method::SecurityKey => 3,
        }
    }
}

/// The rows of the first form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Server,
    Email,
    Password,
    /// Master password, or approval from another device.
    With,
}

/// Where the sign-in is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Form,
    /// Waiting for the server; the text says for what.
    Working(&'static str),
    /// Choosing the second step.
    Method {
        methods: Vec<Method>,
        selected: usize,
    },
    /// Typing a code.
    Code(Method),
    /// Typing the code that confirms a new device.
    NewDevice,
    /// Waiting for a touch of the security key.
    SecurityKey,
    /// Waiting for another device to approve.
    Approval {
        phrase: String,
    },
}

/// What the last attempt carried, to tell a refusal of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Code(Method),
    Key,
    DeviceCode,
}

/// How a key press or an event left the sign-in.
pub enum Outcome {
    Going,
    Done(Box<Profile>),
    Cancelled,
}

pub struct SignIn {
    /// The saved account's local ID, or empty for a new account.
    pub target: String,
    pub step: Step,
    pub server: String,
    pub email: String,
    pub password: Zeroizing<String>,
    /// The code being typed.
    pub code: Zeroizing<String>,
    pub from_device: bool,
    pub remember: bool,
    pub focus: Field,
    /// A saved account: its server and email stay as they are.
    pub saved: bool,
    pub error: Option<String>,
    pub info: Option<String>,
    parsed: Option<Server>,
    challenge: Option<Box<TwoFactorChallenge>>,
    emailed: bool,
    sent: Option<Sent>,
    device_code: Option<String>,
    next_poll: Option<Instant>,
    approval_deadline: Option<Instant>,
}

impl SignIn {
    /// A new account.
    pub fn new() -> SignIn {
        SignIn {
            target: String::new(),
            step: Step::Form,
            server: String::new(),
            email: String::new(),
            password: secret(),
            code: secret(),
            from_device: false,
            remember: false,
            focus: Field::Server,
            saved: false,
            error: None,
            info: None,
            parsed: None,
            challenge: None,
            emailed: false,
            sent: None,
            device_code: None,
            next_poll: None,
            approval_deadline: None,
        }
    }

    /// A saved account whose unlock found it must sign in again: it goes
    /// on with the password typed and the server's question.
    pub fn again(
        profile: &Profile,
        password: Zeroizing<String>,
        challenge: Option<Box<TwoFactorChallenge>>,
        now: Instant,
    ) -> (SignIn, Vec<Request>) {
        let mut flow = SignIn::new();
        flow.target = profile.id.clone();
        flow.server = profile.server.name.clone();
        flow.email = profile.email.clone();
        flow.parsed = Some(profile.server.clone());
        flow.saved = true;
        flow.password = password;
        flow.focus = Field::Password;
        let first = match challenge {
            Some(challenge) => Event::TwoFactorRequired { challenge },
            None => Event::NewDeviceRequired,
        };
        let (requests, _) = flow.event(first, now);
        (flow, requests)
    }

    /// The fields the form shows, in order.
    pub fn fields(&self) -> Vec<Field> {
        let mut fields = vec![Field::Server, Field::Email];
        if !self.from_device {
            fields.push(Field::Password);
        }
        fields.push(Field::With);
        fields
    }

    fn request(&self, command: Command) -> Request {
        Request::Account {
            account: self.target.clone(),
            command,
        }
    }

    fn server(&self) -> Server {
        self.parsed
            .clone()
            .unwrap_or_else(|| Server::parse("bitwarden.com").expect("a known server"))
    }

    fn sign_in(&self, second: Option<Second>) -> Request {
        self.request(Command::SignIn(Box::new(SignInRequest {
            server: self.server(),
            email: self.email.trim().to_string(),
            password: self.password.clone(),
            second,
            new_device_code: self.device_code.clone(),
            device: None,
        })))
    }

    /// Stops what waits in the daemon, for leaving the sign-in.
    fn cancel(&self) -> Vec<Request> {
        match self.step {
            Step::Approval { .. } => vec![self.request(Command::CancelDeviceLogin)],
            Step::SecurityKey => vec![Request::CancelSecurityKey],
            _ => Vec::new(),
        }
    }

    pub fn key(&mut self, key: KeyEvent, now: Instant) -> (Vec<Request>, Outcome) {
        if key.code == KeyCode::Esc {
            return (self.cancel(), Outcome::Cancelled);
        }
        let requests = match self.step.clone() {
            Step::Form => self.form_key(key, now),
            Step::Method { methods, selected } => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.step = Step::Method {
                        selected: selected.saturating_sub(1),
                        methods,
                    };
                    Vec::new()
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    let selected = (selected + 1).min(methods.len().saturating_sub(1));
                    self.step = Step::Method { methods, selected };
                    Vec::new()
                }
                KeyCode::Enter => match methods.get(selected) {
                    Some(method) => self.choose(*method),
                    None => Vec::new(),
                },
                _ => Vec::new(),
            },
            Step::Code(method) => match key.code {
                KeyCode::Tab => {
                    self.remember = !self.remember;
                    Vec::new()
                }
                KeyCode::Enter => self.send_code(method),
                _ => {
                    edit_text(&mut self.code, key);
                    Vec::new()
                }
            },
            Step::NewDevice => match key.code {
                KeyCode::Enter => {
                    let code: String = self.code.split_whitespace().collect();
                    if code.is_empty() {
                        self.error = Some("Type the code from the email".into());
                        return (Vec::new(), Outcome::Going);
                    }
                    self.device_code = Some(code);
                    self.sent = Some(Sent::DeviceCode);
                    self.step = Step::Working("Signing in…");
                    self.error = None;
                    vec![self.sign_in(None)]
                }
                _ => {
                    edit_text(&mut self.code, key);
                    Vec::new()
                }
            },
            Step::Working(_) | Step::SecurityKey | Step::Approval { .. } => Vec::new(),
        };
        (requests, Outcome::Going)
    }

    fn form_key(&mut self, key: KeyEvent, now: Instant) -> Vec<Request> {
        let fields = self.fields();
        let at = fields.iter().position(|f| *f == self.focus).unwrap_or(0);
        let back = key.code == KeyCode::BackTab
            || key.code == KeyCode::Up
            || key.code == KeyCode::Tab && key.modifiers.contains(KeyModifiers::SHIFT);
        match key.code {
            _ if back => self.focus = fields[at.saturating_sub(1)],
            KeyCode::Tab | KeyCode::Down => self.focus = fields[(at + 1).min(fields.len() - 1)],
            KeyCode::Enter => return self.submit(now),
            _ => match self.focus {
                Field::Server if !self.saved => edit_text(&mut self.server, key),
                Field::Email if !self.saved => edit_text(&mut self.email, key),
                Field::Password => edit_text(&mut self.password, key),
                Field::With => {
                    if matches!(
                        key.code,
                        KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right
                    ) {
                        self.from_device = !self.from_device;
                    }
                }
                _ => {}
            },
        }
        Vec::new()
    }

    /// Starts signing in with what the form holds.
    fn submit(&mut self, now: Instant) -> Vec<Request> {
        self.error = None;
        self.info = None;
        if !self.saved {
            match Server::parse(self.server.trim()) {
                Ok(server) => self.parsed = Some(server),
                Err(e) => {
                    self.error = Some(format!("Server: {e}"));
                    self.focus = Field::Server;
                    return Vec::new();
                }
            }
            if !self.email.contains('@') {
                self.error = Some("Type the account's email address".into());
                self.focus = Field::Email;
                return Vec::new();
            }
        }
        if !self.from_device && self.password.is_empty() {
            self.error = Some("Type the master password".into());
            self.focus = Field::Password;
            return Vec::new();
        }
        self.challenge = None;
        self.emailed = false;
        self.sent = None;
        self.device_code = None;
        let mut requests = Vec::new();
        if self.target.is_empty() {
            requests.push(Request::NewSignIn);
        }
        if self.from_device {
            self.step = Step::Working("Asking for approval…");
            self.approval_deadline = Some(now + APPROVAL_WAIT);
            requests.push(self.request(Command::StartDeviceLogin {
                server: self.server(),
                email: self.email.trim().to_string(),
                device: None,
            }));
        } else {
            self.step = Step::Working("Signing in…");
            requests.push(self.sign_in(None));
        }
        requests
    }

    /// The server asks for a second step: offer the account's methods, or
    /// go straight on with its only one.
    fn show_methods(&mut self) -> Vec<Request> {
        let Some(challenge) = &self.challenge else {
            return Vec::new();
        };
        let mut methods: Vec<Method> = challenge
            .providers
            .iter()
            .copied()
            .filter(|p| p.supported())
            .filter_map(Method::of)
            .collect();
        methods.sort_by_key(|m| m.rank());
        methods.dedup();
        match methods.as_slice() {
            [] => {
                self.error =
                    Some("This account uses a two-step login method huja does not support".into());
                self.step = Step::Form;
                Vec::new()
            }
            [one] => self.choose(*one),
            _ => {
                self.step = Step::Method {
                    methods,
                    selected: 0,
                };
                Vec::new()
            }
        }
    }

    fn choose(&mut self, method: Method) -> Vec<Request> {
        self.code = secret();
        match method {
            Method::SecurityKey => {
                let options = self
                    .challenge
                    .as_ref()
                    .and_then(|c| c.webauthn_options())
                    .cloned();
                let Some(options) = options else {
                    self.error = Some(
                        "The server sent no security key details (Vaultwarden offers \
                         security keys only when its DOMAIN is a host name)"
                            .into(),
                    );
                    self.step = Step::Form;
                    return Vec::new();
                };
                let second = Second::SecurityKey {
                    options,
                    remember: self.remember,
                    cancel: Cancel::new(),
                };
                self.sent = Some(Sent::Key);
                self.step = Step::SecurityKey;
                vec![self.second(second)]
            }
            Method::Email if !self.emailed && !self.from_device => {
                self.step = Step::Working("Having the code emailed…");
                vec![self.request(Command::SendEmailCode {
                    server: self.server(),
                    email: self.email.trim().to_string(),
                    password: self.password.clone(),
                    device: None,
                })]
            }
            method => {
                self.step = Step::Code(method);
                Vec::new()
            }
        }
    }

    /// The second step, sent the way this sign-in started.
    fn second(&self, second: Second) -> Request {
        if self.from_device {
            self.request(Command::FinishDeviceLogin {
                server: self.server(),
                second: Some(second),
            })
        } else {
            self.sign_in(Some(second))
        }
    }

    fn send_code(&mut self, method: Method) -> Vec<Request> {
        let code = match method {
            Method::YubiKey => self.code.trim().to_string(),
            _ => self.code.split_whitespace().collect(),
        };
        if code.is_empty() {
            self.error = Some("Type the code".into());
            return Vec::new();
        }
        self.error = None;
        self.sent = Some(Sent::Code(method));
        self.step = Step::Working("Signing in…");
        let second = Second::Code(method.provider(), code, self.remember);
        vec![self.second(second)]
    }

    /// What the sign-in worker answered.
    pub fn event(&mut self, event: Event, now: Instant) -> (Vec<Request>, Outcome) {
        let mut requests = Vec::new();
        match event {
            Event::SignedIn { profile, .. } => return (requests, Outcome::Done(profile)),
            Event::TwoFactorRequired { challenge } => {
                self.challenge = Some(challenge);
                match self.sent.take() {
                    Some(Sent::Code(method)) => {
                        self.error = Some("That code was not accepted".into());
                        self.code = secret();
                        self.step = Step::Code(method);
                    }
                    Some(Sent::Key) => {
                        self.error = Some("The security key was not accepted".into());
                        self.step = Step::Form;
                    }
                    _ => requests = self.show_methods(),
                }
            }
            Event::EmailSent => {
                self.emailed = true;
                let hint = self
                    .challenge
                    .as_ref()
                    .and_then(|c| c.email_hint().map(str::to_string))
                    .unwrap_or_else(|| self.email.clone());
                self.info = Some(format!("A code was emailed to {hint}"));
                self.step = Step::Code(Method::Email);
            }
            Event::NewDeviceRequired => {
                if self.sent.take() == Some(Sent::DeviceCode) {
                    self.error = Some("The new-device code was not accepted".into());
                } else {
                    self.info = Some(format!(
                        "A code to confirm this new device was emailed to {}",
                        self.email
                    ));
                }
                self.code = secret();
                self.step = Step::NewDevice;
            }
            Event::DeviceLoginStarted { phrase } => {
                self.step = Step::Approval { phrase };
                self.next_poll = Some(now + POLL_EVERY);
            }
            Event::DeviceLoginWaiting => self.next_poll = Some(now + POLL_EVERY),
            Event::DeviceLoginEnded { message } => {
                self.error = Some(message);
                self.step = Step::Form;
            }
            Event::Failed { message } => match (self.sent, &self.step) {
                // Some servers turn a wrong code down with an error.
                (Some(Sent::Code(method)), _) if self.challenge.is_some() => {
                    self.sent = None;
                    self.error = Some(message);
                    self.code = secret();
                    self.step = Step::Code(method);
                }
                // A hiccup while waiting for another device: keep waiting.
                (None, Step::Approval { .. }) => self.next_poll = Some(now + POLL_EVERY),
                _ => {
                    self.sent = None;
                    self.error = Some(message);
                    self.step = Step::Form;
                }
            },
            _ => {}
        }
        (requests, Outcome::Going)
    }

    /// Polls for another device's approval; gives up after five minutes.
    pub fn tick(&mut self, now: Instant) -> Vec<Request> {
        if !matches!(self.step, Step::Approval { .. }) {
            return Vec::new();
        }
        if self.approval_deadline.is_some_and(|d| now >= d) {
            let cancel = self.cancel();
            self.error = Some("No device approved the login within 5 minutes".into());
            self.step = Step::Form;
            self.next_poll = None;
            return cancel;
        }
        match self.next_poll {
            Some(at) if now >= at => {
                self.next_poll = None;
                vec![self.request(Command::PollDeviceLogin)]
            }
            _ => Vec::new(),
        }
    }
}
