//! Full-screen console dashboard: a "web page in the terminal".
//!
//! The header shows live counters (MATCH / MISMATCH / ...), uptime, the monitored ports and
//! interfaces; below it the most recent log lines fill the rest of the screen. Validators push
//! entries into a shared [`Dashboard`]; [`render_loop`] redraws it a few times per second on the
//! terminal's alternate screen, so the shell history is untouched and restored on exit.
//!
//! The dashboard is only switched on when stdout is a terminal. Otherwise (pipes, `docker logs`,
//! `--no-dashboard`) callers fall back to plain `log` lines, see [`Dashboard::tui`].

use std::collections::VecDeque;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::jev::Status;

/// Entries kept in memory; more than any terminal has rows.
const KEEP: usize = 500;
/// Rows taken by everything but the log: title, 3 info lines, log heading, footer.
const CHROME_ROWS: usize = 6;
/// Extra rows taken by the LLM panel's heading.
const LLM_HEADING_ROWS: usize = 1;
/// Columns before the message in a log row: `HH:MM:SS ` plus a 9-wide label and a space.
const PREFIX_COLS: usize = 19;
const REDRAW_EVERY: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Status(Status),
    Error,
}

impl Kind {
    /// 9-wide label and its ANSI colour.
    fn label(self) -> (&'static str, &'static str) {
        match self {
            Kind::Status(Status::Match) => ("MATCH    ", "1;32"),
            Kind::Status(Status::Mismatch) => ("MISMATCH ", "1;31"),
            Kind::Status(Status::Unsure) => ("UNSURE   ", "1;33"),
            Kind::Status(Status::Unchecked) => ("UNCHECKED", "1;34"),
            Kind::Error => ("ERROR    ", "1;35"),
        }
    }
}

/// What the LLM panel is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LlmState {
    /// Nothing to analyse yet.
    Idle,
    /// A request for the last `n` logs is in flight.
    Thinking(usize),
    /// The last answer was based on `n` logs.
    Done(usize),
    Failed(String),
}

struct LlmPanel {
    model: String,
    /// How many of the last logs are handed to the model.
    logs: usize,
    state: LlmState,
    text: String,
    updated: Option<libc::time_t>,
}

struct Entry {
    at: libc::time_t,
    kind: Kind,
    text: String,
}

#[derive(Default)]
struct Inner {
    matched: u64,
    mismatched: u64,
    unsure: u64,
    unchecked: u64,
    errors: u64,
    /// Entries ever pushed; lets the LLM task tell whether anything is new.
    seq: u64,
    entries: VecDeque<Entry>,
    llm: Option<LlmPanel>,
}

impl Inner {
    fn push(&mut self, kind: Kind, text: String) {
        match kind {
            Kind::Status(Status::Match) => self.matched += 1,
            Kind::Status(Status::Mismatch) => self.mismatched += 1,
            Kind::Status(Status::Unsure) => self.unsure += 1,
            Kind::Status(Status::Unchecked) => self.unchecked += 1,
            Kind::Error => self.errors += 1,
        }
        self.seq += 1;
        let keep = KEEP.max(self.llm.as_ref().map_or(0, |l| l.logs));
        while self.entries.len() >= keep {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry { at: now(), kind, text });
    }
}

pub struct Dashboard {
    started: Instant,
    ports: Vec<u16>,
    ifaces: Vec<String>,
    /// Human description of the validator, e.g. `jev enabled (jev-latest)`.
    validator: String,
    tui: bool,
    /// Cap on the log rows shown (`--lines`); `None` = as many as fit.
    max_lines: Option<usize>,
    inner: Mutex<Inner>,
}

impl Dashboard {
    pub fn new(
        tui: bool,
        ports: Vec<u16>,
        ifaces: Vec<String>,
        validator: String,
        max_lines: Option<usize>,
        llm: Option<(String, usize)>,
    ) -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            ports,
            ifaces,
            validator,
            tui,
            max_lines,
            inner: Mutex::new(Inner {
                llm: llm.map(|(model, logs)| LlmPanel {
                    model,
                    logs,
                    state: LlmState::Idle,
                    text: String::new(),
                    updated: None,
                }),
                ..Inner::default()
            }),
        })
    }

    /// Whether the full-screen view is active. When false, callers print plain log lines instead.
    pub fn tui(&self) -> bool {
        self.tui
    }

    /// Count a judged connection and add it to the log. `text` is plain, uncoloured.
    pub fn record(&self, status: Status, text: String) {
        self.lock().push(Kind::Status(status), text);
    }

    /// Count and show a problem (validator unreachable, events dropped, ...). Outside the
    /// dashboard it goes to the normal error log.
    pub fn error(&self, text: String) {
        if !self.tui {
            log::error!("{text}");
        }
        self.lock().push(Kind::Error, text);
    }

    /// The last `n` log rows as plain text (`HH:MM:SS LABEL message`), oldest first, and the
    /// number of entries pushed so far (changes whenever there is something new).
    pub fn recent_logs(&self, n: usize) -> (u64, Vec<String>) {
        let i = self.lock();
        let skip = i.entries.len().saturating_sub(n);
        let rows = i
            .entries
            .iter()
            .skip(skip)
            .map(|e| format!("{} {} {}", clock(e.at), e.kind.label().0.trim_end(), e.text))
            .collect();
        (i.seq, rows)
    }

    /// The LLM request for `n` logs has started.
    pub fn llm_thinking(&self, n: usize) {
        if let Some(l) = self.lock().llm.as_mut() {
            l.state = LlmState::Thinking(n);
        }
    }

    /// The LLM explained `n` logs. Outside the dashboard the text goes to the normal log.
    pub fn llm_result(&self, n: usize, text: String) {
        if !self.tui {
            log::info!("llm analysis of the last {n} logs:\n{text}");
        }
        if let Some(l) = self.lock().llm.as_mut() {
            l.state = LlmState::Done(n);
            l.text = text;
            l.updated = Some(now());
        }
    }

    /// The LLM could not answer. Kept out of the log entries on purpose: they would count as
    /// news and trigger another analysis.
    pub fn llm_failed(&self, why: String) {
        if !self.tui {
            log::error!("llm analysis failed: {why}");
        }
        if let Some(l) = self.lock().llm.as_mut() {
            l.state = LlmState::Failed(why);
        }
    }

    /// One line with the totals, printed after the dashboard closes so they stay on screen.
    pub fn summary(&self) -> String {
        let i = self.lock();
        format!(
            "uptime {}: {} match, {} mismatch, {} unsure, {} unchecked, {} errors",
            uptime(self.started.elapsed()),
            i.matched,
            i.mismatched,
            i.unsure,
            i.unchecked,
            i.errors
        )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock cannot leave the counters inconsistent.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The whole screen as one string for a terminal of `cols` x `rows`.
    fn render(&self, cols: usize, rows: usize) -> String {
        let i = self.lock();
        let cols = cols.max(20);
        let total = i.matched + i.mismatched + i.unsure + i.unchecked;
        let paint = |text: String, code: &str| format!("\x1b[{code}m{text}\x1b[0m");

        let mut lines: Vec<String> = Vec::new();
        let title = format!(" eBPF Port Sentinel{}", " ".repeat(cols.saturating_sub(19)));
        lines.push(paint(fit(&title, cols), "1;7"));
        lines.push(format!(
            " Uptime {}    Connections {total}    Validator {}",
            paint(uptime(self.started.elapsed()), "1"),
            self.validator
        ));
        lines.push(format!(
            " Interfaces {}    Ports {}",
            paint(self.ifaces.join(", "), "1;36"),
            paint(
                self.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", "),
                "1;36"
            )
        ));
        lines.push(format!(
            " {}  {}  {}  {}  {}",
            paint(format!("MATCH {}", i.matched), "1;32"),
            paint(format!("MISMATCH {}", i.mismatched), "1;31"),
            paint(format!("UNSURE {}", i.unsure), "1;33"),
            paint(format!("UNCHECKED {}", i.unchecked), "1;34"),
            paint(format!("ERRORS {}", i.errors), "1;35"),
        ));

        let llm = i.llm.as_ref();
        let avail = rows.saturating_sub(CHROME_ROWS + if llm.is_some() { LLM_HEADING_ROWS } else { 0 });
        // With the LLM panel the log gets the top ~60% and the explanation the rest.
        let fit_rows = if llm.is_some() { avail.saturating_sub((avail * 2 / 5).max(1)).max(1) } else { avail.max(1) };
        let shown = self.max_lines.map_or(fit_rows, |n| n.clamp(1, fit_rows));
        let heading = format!("─ Last {shown} logs ");
        let rule = "─".repeat(cols.saturating_sub(heading.chars().count()));
        lines.push(paint(fit(&format!("{heading}{rule}"), cols), "2"));

        let skip = i.entries.len().saturating_sub(shown);
        for e in i.entries.iter().skip(skip) {
            let (label, code) = e.kind.label();
            lines.push(format!(
                "{} {} {}",
                paint(clock(e.at), "2"),
                paint(label.to_owned(), code),
                fit(&e.text, cols.saturating_sub(PREFIX_COLS))
            ));
        }
        // Pad so the footer stays on the last row.
        let blanks = shown.saturating_sub(i.entries.len().min(shown));
        lines.extend(std::iter::repeat_n(String::new(), blanks));

        if let Some(l) = llm {
            let llm_rows = avail.saturating_sub(shown).max(1);
            let status = match &l.state {
                LlmState::Idle => "waiting for logs".to_owned(),
                LlmState::Thinking(n) => format!("analysing the last {n} logs..."),
                LlmState::Done(n) => format!(
                    "last {n} logs, updated {}",
                    l.updated.map_or_else(|| "-".into(), clock)
                ),
                LlmState::Failed(_) => "failed".to_owned(),
            };
            let heading = format!("─ LLM {} · {status} ", l.model);
            let rule = "─".repeat(cols.saturating_sub(heading.chars().count()));
            lines.push(paint(fit(&format!("{heading}{rule}"), cols), "2"));

            let (text, code) = match &l.state {
                LlmState::Failed(why) => (format!("LLM request failed: {why}"), "1;31"),
                LlmState::Idle if l.text.is_empty() => (String::new(), "0"),
                // Keep showing the previous explanation while the next one is computed.
                _ => (l.text.clone(), "0"),
            };
            let mut body = wrap(&text, cols.saturating_sub(2));
            if body.len() > llm_rows {
                body.truncate(llm_rows);
                if let Some(last) = body.last_mut() {
                    *last = fit(&format!("{last} …"), cols.saturating_sub(2));
                }
            }
            let used = body.len();
            lines.extend(body.into_iter().map(|b| format!(" {}", paint(b, code))));
            lines.extend(std::iter::repeat_n(String::new(), llm_rows - used));
        }
        lines.push(paint(" Ctrl-C to quit".to_owned(), "2"));

        // Home, then every line cleared to its end, then clear whatever is left below.
        format!("\x1b[H{}\x1b[K\x1b[J", lines.join("\x1b[K\n"))
    }
}

/// Redraw forever (until aborted). Meant to be `tokio::spawn`ed while the [`Screen`] is held.
pub async fn render_loop(dash: Arc<Dashboard>) {
    let mut tick = tokio::time::interval(REDRAW_EVERY);
    loop {
        tick.tick().await;
        let (cols, rows) = term_size();
        let frame = dash.render(cols, rows);
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(frame.as_bytes());
        let _ = out.flush();
    }
}

/// Holds the terminal's alternate screen; restores the normal screen and cursor on drop, also on
/// an early `?` return.
pub struct Screen;

impl Screen {
    pub fn enter() -> Self {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J");
        let _ = out.flush();
        Screen
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(b"\x1b[?25h\x1b[?1049l");
        let _ = out.flush();
    }
}

/// (columns, rows) of the terminal on stdout; 80x24 when it cannot be read.
fn term_size() -> (usize, usize) {
    // SAFETY: winsize is plain data and TIOCGWINSZ only writes into it.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0;
    if ok && ws.ws_col > 0 && ws.ws_row > 0 {
        (ws.ws_col as usize, ws.ws_row as usize)
    } else {
        (80, 24)
    }
}

fn now() -> libc::time_t {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as libc::time_t)
}

/// Local wall-clock `HH:MM:SS`.
fn clock(t: libc::time_t) -> String {
    // SAFETY: tm is plain data; localtime_r fills it from `t` without touching shared state.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return "--:--:--".into();
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

fn uptime(d: Duration) -> String {
    let s = d.as_secs();
    let (days, h, m, s) = (s / 86_400, s / 3600 % 24, s / 60 % 60, s % 60);
    if days > 0 { format!("{days}d {h:02}:{m:02}:{s:02}") } else { format!("{h:02}:{m:02}:{s:02}") }
}

/// Word-wrap `text` to `width` columns; newlines are kept, over-long words are split.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut out = Vec::new();
    for para in text.lines() {
        let mut cur = String::new();
        let mut len = 0;
        for word in para.split_whitespace() {
            let mut word: Vec<char> = word.chars().collect();
            while word.len() > width {
                if len > 0 {
                    out.push(std::mem::take(&mut cur));
                    len = 0;
                }
                out.push(word.drain(..width).collect());
            }
            let wl = word.len();
            if wl == 0 {
                continue;
            }
            if len > 0 && len + 1 + wl > width {
                out.push(std::mem::take(&mut cur));
                len = 0;
            }
            if len > 0 {
                cur.push(' ');
                len += 1;
            }
            cur.extend(word);
            len += wl;
        }
        out.push(cur);
    }
    while out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    out
}

/// Cut `s` to at most `width` characters, ending in `…` when something was dropped.
fn fit(s: &str, width: usize) -> String {
    if s.chars().count() <= width {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(width.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dash(max_lines: Option<usize>) -> Arc<Dashboard> {
        Dashboard::new(true, vec![5672, 1883], vec!["eth0".into(), "lo".into()], "enabled".into(), max_lines, None)
    }

    fn dash_llm(keep: usize) -> Arc<Dashboard> {
        Dashboard::new(
            true,
            vec![5672],
            vec!["lo".into()],
            "enabled".into(),
            None,
            Some(("qwen3:8b".into(), keep)),
        )
    }

    /// Drop the ANSI escapes so assertions read like the screen does.
    fn plain(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for n in chars.by_ref() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn shows_counters_ports_and_interfaces() {
        let d = dash(None);
        d.record(Status::Match, "a".into());
        d.record(Status::Match, "b".into());
        d.record(Status::Mismatch, "c".into());
        d.error("boom".into());
        let screen = plain(&d.render(100, 30));
        assert!(screen.contains("MATCH 2"), "{screen}");
        assert!(screen.contains("MISMATCH 1"), "{screen}");
        assert!(screen.contains("ERRORS 1"), "{screen}");
        assert!(screen.contains("Interfaces eth0, lo"), "{screen}");
        assert!(screen.contains("Ports 5672, 1883"), "{screen}");
        assert!(screen.contains("Uptime 00:00:0"), "{screen}");
    }

    #[test]
    fn shows_only_the_last_entries_that_fit() {
        let d = dash(Some(2));
        for n in 0..5 {
            d.record(Status::Match, format!("entry-{n}"));
        }
        let screen = plain(&d.render(100, 30));
        assert!(!screen.contains("entry-2"), "{screen}");
        assert!(screen.contains("entry-3") && screen.contains("entry-4"), "{screen}");
        assert!(screen.contains("Last 2 logs"), "{screen}");
        // The counters still count everything.
        assert!(screen.contains("MATCH 5"), "{screen}");
    }

    #[test]
    fn frame_fills_the_terminal_height() {
        let d = dash(None);
        d.record(Status::Unsure, "x".into());
        assert_eq!(plain(&d.render(80, 24)).lines().count(), 24);
    }

    #[test]
    fn long_messages_are_cut_to_the_width() {
        let d = dash(None);
        d.record(Status::Match, "x".repeat(500));
        let screen = plain(&d.render(60, 24));
        assert!(screen.lines().all(|l| l.chars().count() <= 60), "{screen}");
    }

    #[test]
    fn keeps_a_bounded_history() {
        let d = dash(None);
        for n in 0..KEEP + 10 {
            d.record(Status::Match, n.to_string());
        }
        assert_eq!(d.lock().entries.len(), KEEP);
    }

    #[test]
    fn llm_panel_is_split_from_the_logs() {
        let d = dash_llm(200);
        d.record(Status::Match, "a-log-row".into());
        d.llm_result(1, "all traffic looks normal".into());
        let screen = plain(&d.render(100, 30));
        let log_at = screen.find("a-log-row").expect(&screen);
        let head_at = screen.find("LLM qwen3:8b").expect(&screen);
        let text_at = screen.find("all traffic looks normal").expect(&screen);
        assert!(log_at < head_at && head_at < text_at, "{screen}");
        assert_eq!(screen.lines().count(), 30, "{screen}");
        assert!(!plain(&dash(None).render(100, 30)).contains("LLM"));
    }

    #[test]
    fn llm_failure_is_shown_without_new_entries() {
        let d = dash_llm(200);
        d.record(Status::Match, "x".into());
        let (seq, _) = d.recent_logs(10);
        d.llm_failed("connection refused".into());
        assert_eq!(d.recent_logs(10).0, seq);
        assert!(plain(&d.render(100, 30)).contains("connection refused"));
    }

    #[test]
    fn recent_logs_returns_the_last_n_and_llm_raises_the_cap() {
        let d = dash_llm(KEEP + 100);
        for n in 0..KEEP + 50 {
            d.record(Status::Match, format!("e{n}"));
        }
        assert_eq!(d.lock().entries.len(), KEEP + 50);
        let (seq, rows) = d.recent_logs(3);
        assert_eq!(seq as usize, KEEP + 50);
        assert_eq!(rows.len(), 3);
        assert!(rows[2].ends_with(&format!("e{}", KEEP + 49)), "{rows:?}");
    }

    #[test]
    fn wrap_splits_on_words_and_long_words() {
        assert_eq!(wrap("aaa bbb ccc", 7), vec!["aaa bbb", "ccc"]);
        assert_eq!(wrap("a\n\nb", 5), vec!["a", "", "b"]);
        assert_eq!(wrap("abcdefg", 3), vec!["abc", "def", "g"]);
    }

    #[test]
    fn uptime_format() {
        assert_eq!(uptime(Duration::from_secs(5)), "00:00:05");
        assert_eq!(uptime(Duration::from_secs(3 * 3600 + 62)), "03:01:02");
        assert_eq!(uptime(Duration::from_secs(86_400 + 3)), "1d 00:00:03");
    }

    #[test]
    fn fit_truncates_with_ellipsis() {
        assert_eq!(fit("abcdef", 4), "abc…");
        assert_eq!(fit("abc", 4), "abc");
    }
}
