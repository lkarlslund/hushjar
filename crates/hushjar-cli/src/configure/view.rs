//! Drawing `huja configure`: the tabs, the dialogs over them, and the
//! questions over everything.

use std::time::Instant;

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};

use super::sign_in::{Field, SignIn, Step};
use super::state::{App, Dialog, PasswordDialog, Row, Tab};

const SELECTED: Style = Style::new().add_modifier(Modifier::REVERSED);
const DIM: Style = Style::new().fg(Color::DarkGray);
const ERROR: Style = Style::new().fg(Color::Red);
const BOLD: Style = Style::new().add_modifier(Modifier::BOLD);

/// The keys the bottom line lists for what has the keyboard.
pub fn help(app: &App) -> &'static str {
    if !app.asks.is_empty() {
        return "a allow   d deny";
    }
    match &app.dialog {
        Some(Dialog::Password(_)) => return "Enter confirm   Esc cancel",
        Some(Dialog::Confirm { .. }) => return "y yes   n no",
        Some(Dialog::Choice(_)) => return "↑↓ choose   Enter set   Esc back",
        Some(Dialog::SignIn(flow)) => {
            return match flow.step {
                Step::Form => "Tab next field   Space switch   Enter sign in   Esc cancel",
                Step::Method { .. } => "↑↓ choose   Enter continue   Esc cancel",
                Step::Code(_) => "Enter sign in   Tab remember this device   Esc cancel",
                Step::NewDevice => "Enter sign in   Esc cancel",
                _ => "Esc cancel",
            };
        }
        None => {}
    }
    if app.ssh_wait.is_some() {
        return "↑↓ account   Enter unlock   Esc refuse";
    }
    match app.tab {
        Tab::Accounts => {
            "↑↓ select   u unlock   l lock   n sign in   o sign out   x remove   Tab settings   q quit"
        }
        Tab::Settings => "↑↓ select   Enter change   Tab accounts   q quit",
    }
}

pub fn draw(frame: &mut Frame, app: &App, now: Instant) {
    let [top, body, note, keys] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(2),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    draw_top(frame, app, top);
    match app.tab {
        Tab::Accounts => draw_accounts(frame, app, body),
        Tab::Settings => draw_settings(frame, app, body),
    }
    if let Some(n) = &app.note {
        let style = if n.error { ERROR } else { Style::new() };
        frame.render_widget(
            Paragraph::new(Span::styled(n.text.as_str(), style)).wrap(Wrap { trim: true }),
            note,
        );
    }
    frame.render_widget(Paragraph::new(Span::styled(help(app), DIM)), keys);
    if app.ssh_wait.is_some() && app.dialog.is_none() {
        draw_ssh_wait(frame, app, now);
    }
    match &app.dialog {
        Some(Dialog::Password(p)) => draw_password(frame, app, p),
        Some(Dialog::Confirm { text, .. }) => {
            let lines = vec![Line::raw(text.as_str()), Line::raw("")];
            let footer = Line::raw("y yes   n no");
            boxed(frame, 60, "Are you sure?", lines, Some(footer));
        }
        Some(Dialog::Choice(choice)) => {
            let height = choice.options.len() as u16 + 2;
            let inner = popup_sized(frame, 64, height, &choice.title);
            let items: Vec<ListItem> = choice
                .options
                .iter()
                .map(|(label, _)| ListItem::new(label.as_str()))
                .collect();
            let mut state = ListState::default().with_selected(Some(choice.selected));
            frame.render_stateful_widget(
                List::new(items)
                    .highlight_style(SELECTED)
                    .highlight_symbol("> "),
                inner,
                &mut state,
            );
        }
        Some(Dialog::SignIn(flow)) => draw_sign_in(frame, flow),
        None => {}
    }
    if let Some(ask) = app.asks.front() {
        let left = ask.deadline.saturating_duration_since(now).as_secs();
        let mut lines = vec![Line::styled(ask.text.as_str(), BOLD)];
        if !ask.details.is_empty() {
            lines.push(Line::raw(""));
            lines.extend(
                ask.details
                    .lines()
                    .map(|l| Line::styled(l.to_string(), DIM)),
            );
        }
        lines.push(Line::raw(""));
        let footer = Line::from(vec![
            Span::raw(format!("{left} s left   ")),
            Span::styled("a", BOLD),
            Span::raw(" allow   "),
            Span::styled("d", BOLD),
            Span::raw(" deny"),
        ]);
        let title = match app.asks.len() {
            1 => "Approval needed".to_string(),
            n => format!("Approval needed (1 of {n})"),
        };
        boxed(frame, 76, &title, lines, Some(footer));
    }
}

fn draw_top(frame: &mut Frame, app: &App, area: Rect) {
    let tab = |label: &'static str, on: bool| {
        if on {
            Span::styled(label, SELECTED)
        } else {
            Span::raw(label)
        }
    };
    let left = Line::from(vec![
        Span::styled(" Hushjar ", BOLD),
        Span::raw(" "),
        tab(" 1 Accounts ", app.tab == Tab::Accounts),
        Span::raw(" "),
        tab(" 2 Settings ", app.tab == Tab::Settings),
    ]);
    let agent = match &app.ssh {
        Some(status) if status.socket.is_ok() => match status.keys {
            1 => "SSH agent: 1 key".to_string(),
            n => format!("SSH agent: {n} keys"),
        },
        Some(_) => "SSH agent: off".to_string(),
        None => String::new(),
    };
    frame.render_widget(Paragraph::new(left), area);
    frame.render_widget(
        Paragraph::new(Line::raw(agent).right_aligned()).style(DIM),
        area,
    );
}

fn draw_accounts(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::default().borders(Borders::ALL).title(" Accounts ");
    if app.accounts.is_empty() {
        frame.render_widget(
            Paragraph::new("No accounts on this computer. Press n to sign in.").block(block),
            area,
        );
        return;
    }
    let width = app
        .accounts
        .iter()
        .map(|a| a.profile.email.chars().count())
        .max()
        .unwrap_or(0);
    let items: Vec<ListItem> = app
        .accounts
        .iter()
        .map(|a| {
            let (state, style) = if a.unlocked {
                ("unlocked", Style::new().fg(Color::Green))
            } else {
                ("locked  ", DIM)
            };
            ListItem::new(Line::from(vec![
                Span::styled(state, style),
                Span::raw(format!(
                    "  {:<width$}  {}",
                    a.profile.email, a.profile.server.name
                )),
            ]))
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.account_row));
    frame.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_style(SELECTED)
            .highlight_symbol("> "),
        area,
        &mut state,
    );
}

fn draw_settings(frame: &mut Frame, app: &App, area: Rect) {
    let rows = app.rows();
    let texts: Vec<(String, String)> = rows.iter().map(|r| app.row_text(r)).collect();
    let width = texts
        .iter()
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or(0);
    let items: Vec<ListItem> = rows
        .iter()
        .zip(&texts)
        .map(|(row, (label, value))| {
            let value_style = if *row == Row::Forget { DIM } else { BOLD };
            ListItem::new(Line::from(vec![
                Span::raw(format!("{label:<width$}  ")),
                Span::styled(value.as_str(), value_style),
            ]))
        })
        .collect();
    let [list, about] = Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).areas(area);
    let mut state = ListState::default().with_selected(Some(app.setting_row));
    frame.render_stateful_widget(
        List::new(items)
            .block(Block::default().borders(Borders::ALL).title(" Settings "))
            .highlight_style(SELECTED)
            .highlight_symbol("> "),
        list,
        &mut state,
    );
    let mut lines = Vec::new();
    if let Some(status) = &app.ssh {
        lines.push(match &status.socket {
            Ok(socket) => Line::raw(format!("SSH agent socket: {socket}")),
            Err(why) if why.is_empty() => Line::raw("SSH agent: not running"),
            Err(why) => Line::raw(format!("SSH agent: not running ({why})")),
        });
    }
    if let Some(problem) = &app.list_problem {
        lines.push(Line::styled(
            format!("SSH key names are not shown: {problem}"),
            DIM,
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).style(DIM).wrap(Wrap { trim: false }),
        about,
    );
}

fn draw_ssh_wait(frame: &mut Frame, app: &App, now: Instant) {
    let Some(wait) = &app.ssh_wait else {
        return;
    };
    let left = wait.deadline.saturating_duration_since(now).as_secs();
    let locked = app.locked();
    let mut lines = vec![
        Line::raw("A program asked the SSH agent for keys. Unlock an account to offer its keys."),
        Line::raw(""),
    ];
    for (i, account) in locked.iter().enumerate() {
        let text = format!(
            "{} ({})",
            account.profile.email, account.profile.server.name
        );
        lines.push(if i == wait.selected {
            Line::styled(format!("> {text}"), SELECTED)
        } else {
            Line::raw(format!("  {text}"))
        });
    }
    lines.push(Line::raw(""));
    let footer = Line::raw(format!("{left} s left   Enter unlock   Esc refuse"));
    boxed(frame, 76, "SSH is waiting for a key", lines, Some(footer));
}

/// Dots for a secret, never the secret.
fn masked(text: &str, focused: bool) -> String {
    let mut shown = "•".repeat(text.chars().count().min(32));
    if focused {
        shown.push('_');
    }
    shown
}

fn draw_password(frame: &mut Frame, app: &App, p: &PasswordDialog) {
    let email = app
        .accounts
        .iter()
        .find(|a| a.profile.id == p.account)
        .map(|a| a.profile.email.as_str())
        .unwrap_or("the account");
    let title = if p.verify {
        format!("Confirm the master password for {email}")
    } else {
        format!("Unlock {email}")
    };
    let mut lines = Vec::new();
    if p.verify {
        lines.push(Line::raw(
            "Typed here, it lets huja use this account and change settings without asking, until it locks.",
        ));
        lines.push(Line::raw(""));
    }
    lines.push(Line::raw(format!(
        "Master password: {}",
        masked(&p.input, !p.busy)
    )));
    if p.busy {
        lines.push(Line::styled("Checking…", DIM));
    }
    if let Some(error) = &p.error {
        lines.push(Line::styled(error.as_str(), ERROR));
    }
    boxed(frame, 64, &title, lines, None);
}

fn draw_sign_in(frame: &mut Frame, flow: &SignIn) {
    let mut lines: Vec<Line> = Vec::new();
    let field = |name: &str, value: String, focused: bool| {
        let marker = if focused { "> " } else { "  " };
        let style = if focused { BOLD } else { Style::new() };
        Line::from(vec![
            Span::raw(marker.to_string()),
            Span::styled(format!("{name:<14}"), style),
            Span::raw(value),
        ])
    };
    let plain = |text: &str, focused: bool| {
        let mut shown = text.to_string();
        if focused {
            shown.push('_');
        }
        shown
    };
    match &flow.step {
        Step::Form => {
            for f in flow.fields() {
                let focused = flow.focus == f;
                lines.push(match f {
                    Field::Server => field(
                        "Server",
                        plain(&flow.server, focused && !flow.saved),
                        focused,
                    ),
                    Field::Email => {
                        field("Email", plain(&flow.email, focused && !flow.saved), focused)
                    }
                    Field::Password => field("Password", masked(&flow.password, focused), focused),
                    Field::With => field(
                        "Sign in with",
                        if flow.from_device {
                            "( ) master password  (•) approval from another device".into()
                        } else {
                            "(•) master password  ( ) approval from another device".into()
                        },
                        focused,
                    ),
                });
            }
        }
        Step::Working(what) => lines.push(Line::raw(*what)),
        Step::Method { methods, selected } => {
            lines.push(Line::raw("Two-step login: choose how"));
            for (i, method) in methods.iter().enumerate() {
                lines.push(if i == *selected {
                    Line::styled(format!("> {}", method.label()), SELECTED)
                } else {
                    Line::raw(format!("  {}", method.label()))
                });
            }
        }
        Step::Code(method) => {
            lines.push(field(
                &format!("{} code", method.label()),
                plain(&flow.code, true),
                true,
            ));
            lines.push(Line::raw(format!(
                "  [{}] Remember this device",
                if flow.remember { "x" } else { " " }
            )));
        }
        Step::NewDevice => {
            lines.push(field("Email code", plain(&flow.code, true), true));
        }
        Step::SecurityKey => lines.push(Line::raw("Touch your security key…")),
        Step::Approval { phrase } => {
            lines.push(Line::raw(format!(
                "Approve this login on a device signed in to {}. It must show this fingerprint phrase:",
                flow.email
            )));
            lines.push(Line::raw(""));
            lines.push(Line::styled(format!("  {phrase}"), BOLD));
            lines.push(Line::raw(""));
            lines.push(Line::styled("Waiting…", DIM));
        }
    }
    if let Some(info) = &flow.info {
        lines.push(Line::raw(""));
        lines.push(Line::raw(info.as_str()));
    }
    if let Some(error) = &flow.error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(error.as_str(), ERROR));
    }
    let title = if flow.saved {
        format!("Sign in again: {}", flow.email)
    } else {
        "Sign in to an account".to_string()
    };
    boxed(frame, 76, &title, lines, None);
}

/// How many rows `text` takes wrapped at word boundaries to `width`, as
/// the paragraph wraps it (closely enough).
fn wrapped_height(text: &str, width: usize) -> usize {
    let width = width.max(1);
    let mut rows = 1;
    let mut used = 0;
    for word in text.split(' ') {
        let mut len = word.chars().count();
        let gap = usize::from(used > 0);
        if used + gap + len <= width {
            used += gap + len;
            continue;
        }
        if used > 0 {
            rows += 1;
        }
        while len > width {
            rows += 1;
            len -= width;
        }
        used = len;
    }
    rows
}

/// A bordered box in the middle, cleared, tall enough for `body` wrapped
/// at its width, with `footer` on its last row so it stays in sight.
fn boxed(frame: &mut Frame, width: u16, title: &str, body: Vec<Line>, footer: Option<Line>) {
    let area = frame.area();
    let width = width.min(area.width.saturating_sub(2)).max(10);
    let inside = width.saturating_sub(2) as usize;
    let rows: usize = body
        .iter()
        .map(|l| {
            let text: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
            wrapped_height(&text, inside)
        })
        .sum();
    let footer_rows = u16::from(footer.is_some());
    let inner = popup_sized(frame, width, rows as u16 + footer_rows + 2, title);
    let [top, bottom] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(footer_rows)]).areas(inner);
    frame.render_widget(Paragraph::new(body).wrap(Wrap { trim: false }), top);
    if let Some(footer) = footer {
        frame.render_widget(Paragraph::new(footer), bottom);
    }
}

fn popup_sized(frame: &mut Frame, width: u16, height: u16, title: &str) -> Rect {
    let area = frame.area();
    let width = width.min(area.width);
    let height = height.min(area.height);
    let rect = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, rect);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {title} "));
    let inner = block.inner(rect);
    frame.render_widget(block, rect);
    inner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_is_counted_by_words() {
        assert_eq!(wrapped_height("", 10), 1);
        assert_eq!(wrapped_height("one two", 10), 1);
        assert_eq!(wrapped_height("one two three", 10), 2);
        assert_eq!(wrapped_height("abcdefghijklmnopqrstuvwxy", 10), 3);
    }
    use hushjar_daemon::daemon::Message;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use crate::configure::state::tests::app;

    fn screen(app: &App, width: u16, height: u16, now: Instant) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw(f, app, now)).unwrap();
        let buffer = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                text.push_str(buffer[(x, y)].symbol());
            }
            text.push('\n');
        }
        text
    }

    #[test]
    fn the_accounts_tab_shows_each_account() {
        let app = app();
        let text = screen(&app, 100, 12, Instant::now());
        assert!(text.contains("locked    sam@example.invalid  vault.example.invalid"));
        assert!(text.contains("unlocked  kim@example.invalid  vault.example.invalid"));
        assert!(text.contains("n sign in"));
        assert!(!text.to_lowercase().contains("bitwarden"));
    }

    #[test]
    fn a_question_covers_everything() {
        let mut app = app();
        let now = Instant::now();
        app.message(
            Message::Ask {
                id: 1,
                text: "ssh wants to use \u{201c}Deploy key\u{201d}".into(),
                details: "ssh (pid 42)".into(),
            },
            now,
        );
        let text = screen(&app, 90, 20, now);
        assert!(text.contains("Approval needed"));
        assert!(text.contains("Deploy key"));
        assert!(text.contains("ssh (pid 42)"));
        assert!(text.contains("60 s left"));
        assert!(text.contains("a allow   d deny"));
        // A small terminal still draws.
        screen(&app, 20, 6, now);
    }

    #[test]
    fn passwords_are_never_drawn() {
        let mut app = app();
        let now = Instant::now();
        app.key(
            crossterm::event::KeyEvent::from(crossterm::event::KeyCode::Char('u')),
            now,
        );
        for c in "hunter2".chars() {
            app.key(
                crossterm::event::KeyEvent::from(crossterm::event::KeyCode::Char(c)),
                now,
            );
        }
        let text = screen(&app, 90, 20, now);
        assert!(text.contains("Unlock sam@example.invalid"));
        assert!(text.contains("•••••••_"));
        assert!(!text.contains("hunter2"));
    }

    #[test]
    fn the_settings_tab_lists_values() {
        let mut app = app();
        app.tab = Tab::Settings;
        let text = screen(&app, 100, 16, Instant::now());
        assert!(text.contains("Enable SSH agent"));
        assert!(text.contains("Ask before huja uses an item"));
        assert!(text.contains("15 minutes"));
    }
}
