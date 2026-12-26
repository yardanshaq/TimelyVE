//! Console output on its way to the browser: decoding, and what to send when
//! a console is opened again.

/// Decodes a byte stream that is read in pieces. A character split between
/// two reads is held back until it is complete.
#[derive(Default)]
pub struct Utf8Stream {
    pending: Vec<u8>,
}

impl Utf8Stream {
    pub fn feed(&mut self, bytes: &[u8]) -> String {
        self.pending.extend_from_slice(bytes);
        let mut out = String::new();
        let mut rest = &self.pending[..];
        loop {
            match std::str::from_utf8(rest) {
                Ok(text) => {
                    out.push_str(text);
                    rest = &[];
                    break;
                }
                Err(e) => {
                    let (good, bad) = rest.split_at(e.valid_up_to());
                    out.push_str(std::str::from_utf8(good).unwrap_or_default());
                    match e.error_len() {
                        Some(n) => {
                            out.push(char::REPLACEMENT_CHARACTER);
                            rest = &bad[n..];
                        }
                        // An unfinished character, at most three bytes.
                        None => {
                            rest = bad;
                            break;
                        }
                    }
                }
            }
        }
        self.pending = rest.to_vec();
        out
    }

    /// What is left when the stream ends in the middle of a character.
    pub fn finish(&mut self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut self.pending)).into_owned()
    }
}

/// Length of the escape sequence at the start of `s`, which begins with ESC.
/// None when its end has not arrived yet.
pub(crate) fn escape_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    match *b.get(1)? {
        b'[' => {
            for (i, c) in b.iter().enumerate().skip(2) {
                match c {
                    0x20..=0x3f => {}
                    0x40..=0x7e => return Some(i + 1),
                    // Not a sequence after all; leave the character alone.
                    _ => return Some(i),
                }
            }
            None
        }
        b']' | b'P' | b'X' | b'^' | b'_' => {
            for (i, c) in b.iter().enumerate().skip(2) {
                match c {
                    0x07 if b[1] == b']' => return Some(i + 1),
                    0x1b => {
                        return match b.get(i + 1) {
                            None => None,
                            Some(b'\\') => Some(i + 2),
                            Some(_) => Some(i),
                        }
                    }
                    0x18 | 0x1a => return Some(i + 1),
                    _ => {}
                }
            }
            None
        }
        0x20..=0x2f => b.get(2).map(|c| if c.is_ascii() { 3 } else { 2 }),
        c if c.is_ascii() => Some(2),
        _ => Some(1),
    }
}

/// Does this control sequence (without `ESC [`) place the cursor elsewhere
/// than in the top left corner?
fn moves_cursor(csi: &str) -> bool {
    match csi.chars().last() {
        Some('H' | 'f') => !matches!(&csi[..csi.len() - 1], "" | "1" | ";" | "1;1" | "1;" | ";1"),
        Some('B' | 'C' | 'E' | 'G' | 'd' | 'e' | 'a' | '`') => true,
        _ => false,
    }
}

/// `text` without escape sequences has a letter or digit.
pub fn has_visible_text(text: &str) -> bool {
    let mut rest = text;
    while let Some(i) = rest.find('\x1b') {
        if rest[..i].chars().any(char::is_alphanumeric) {
            return true;
        }
        match escape_len(&rest[i..]) {
            Some(n) => rest = &rest[i + n..],
            None => return false,
        }
    }
    rest.chars().any(char::is_alphanumeric)
}

const NORMAL_CAP: usize = 128 * 1024;
const ALT_CAP: usize = 256 * 1024;
const PENDING_CAP: usize = 64 * 1024;

/// Terminal modes a program switches on and off and that have to be right
/// when it goes on after a console was opened again: cursor keys, cursor
/// visibility, mouse reports, bracketed paste. (mode, on by default)
const MODES: [(u16, bool); 13] = [
    (1, false), (9, false), (25, true), (1000, false), (1001, false), (1002, false), (1003, false),
    (1004, false), (1005, false), (1006, false), (1015, false), (1016, false), (2004, false),
];

/// What a terminal would show, kept so that a console can be opened again.
///
/// Full-screen programs draw on a second screen. It is kept apart, so it
/// neither pushes the shell's lines out nor ends up between them. Modes are
/// not kept in the text but as a state, because the text is cut and trimmed.
#[derive(Clone)]
pub struct ConsoleHistory {
    normal: String,
    alt: String,
    /// The mode that switched to the second screen, while it is shown.
    alt_mode: Option<u16>,
    /// `alt` has everything since the screen was last empty.
    alt_complete: bool,
    after_home: bool,
    modes: [bool; MODES.len()],
    keypad: bool,
    /// Start of an escape sequence whose end has not arrived yet.
    pending: String,
    printed: u64,
}

impl Default for ConsoleHistory {
    fn default() -> Self {
        Self {
            normal: String::new(),
            alt: String::new(),
            alt_mode: None,
            alt_complete: false,
            after_home: false,
            modes: MODES.map(|(_, on)| on),
            keypad: false,
            pending: String::new(),
            printed: 0,
        }
    }
}

impl ConsoleHistory {
    pub fn push(&mut self, chunk: &str) {
        let mut data = std::mem::take(&mut self.pending);
        data.push_str(chunk);
        let mut rest = data.as_str();
        while !rest.is_empty() {
            let text = rest.find('\x1b').unwrap_or(rest.len());
            if text > 0 {
                self.printed += rest[..text].chars().filter(|c| c.is_alphanumeric()).count() as u64;
                self.store(&rest[..text]);
                self.after_home = false;
                rest = &rest[text..];
                continue;
            }
            match escape_len(rest) {
                Some(n) => {
                    self.escape(&rest[..n]);
                    rest = &rest[n..];
                }
                None if rest.len() > PENDING_CAP => {
                    self.store(rest);
                    break;
                }
                None => {
                    self.pending = rest.to_string();
                    break;
                }
            }
        }
        if self.normal.len() > NORMAL_CAP + NORMAL_CAP / 4 {
            let cut = safe_cut(&self.normal, self.normal.len() - NORMAL_CAP);
            self.normal.drain(..cut);
        }
        if self.alt.len() > ALT_CAP {
            self.alt = String::new();
            self.alt_complete = false;
        }
    }

    fn store(&mut self, text: &str) {
        if self.alt_mode.is_none() {
            self.normal.push_str(text);
        } else if self.alt_complete {
            self.alt.push_str(text);
        }
    }

    fn escape(&mut self, seq: &str) {
        let home = matches!(seq, "\x1b[H" | "\x1b[1;1H");
        match seq {
            "\x1b=" => self.keypad = true,
            "\x1b>" => self.keypad = false,
            "\x1bc" => {
                *self = Self { printed: self.printed, ..Self::default() };
            }
            "\x1b[2J" if self.alt_mode.is_some() && (!self.alt_complete || self.alt.len() > ALT_CAP / 2) => {
                // An empty screen again: start over from here.
                self.alt = if self.after_home { "\x1b[H\x1b[2J".into() } else { seq.into() };
                self.alt_complete = true;
            }
            _ => {
                let set = seq.strip_prefix("\x1b[?").and_then(|p| {
                    p.strip_suffix('h').map(|p| (p, true)).or(p.strip_suffix('l').map(|p| (p, false)))
                });
                match set {
                    Some((params, on)) => self.set_modes(params, on),
                    None => {
                        if seq == "\x1b[!p" {
                            self.modes[0] = false;
                            self.modes[2] = true;
                            self.keypad = false;
                        }
                        self.store(seq);
                    }
                }
            }
        }
        self.after_home = home;
    }

    fn set_modes(&mut self, params: &str, on: bool) {
        for param in params.split(';') {
            let mode = param.parse::<u16>().unwrap_or(0);
            if let Some(i) = MODES.iter().position(|(m, _)| *m == mode) {
                self.modes[i] = on;
            } else if matches!(mode, 47 | 1047 | 1049) {
                if on && self.alt_mode.is_none() {
                    self.alt_mode = Some(mode);
                    self.alt_complete = true;
                } else if !on {
                    self.alt_mode = None;
                }
                self.alt.clear();
            } else {
                self.store(&format!("\x1b[?{param}{}", if on { 'h' } else { 'l' }));
            }
        }
    }

    /// A full-screen program is running.
    pub fn full_screen(&self) -> bool {
        self.alt_mode.is_some()
    }

    /// Letters and digits seen so far.
    pub fn printed(&self) -> u64 {
        self.printed
    }

    /// The program is gone, and with it its screen and modes.
    pub fn program_ended(&mut self) {
        let normal = std::mem::take(&mut self.normal);
        *self = Self { normal, printed: self.printed, ..Self::default() };
    }

    /// What to send to an empty terminal so that live output fits after it.
    /// `lines`: the earlier output of the shell. `screen`: the content of a
    /// full-screen program, which only fits a terminal of the same size.
    pub fn replay(&self, lines: bool, screen: bool) -> String {
        let mut out = if lines { trim_console_replay(&self.normal) } else { String::new() };
        if let Some(mode) = self.alt_mode {
            out.push_str(&format!("\x1b[?{mode}h"));
            if screen && self.alt_complete {
                out.push_str(&self.alt);
            } else {
                out.push_str("\x1b[H\x1b[2J");
            }
        }
        for ((mode, default), on) in MODES.iter().zip(self.modes) {
            if on != *default {
                out.push_str(&format!("\x1b[?{mode}{}", if on { 'h' } else { 'l' }));
            }
        }
        if self.keypad {
            out.push_str("\x1b=");
        }
        out.push_str(&self.pending);
        out
    }
}

/// First position from `from` on where a line, a sequence or at least a
/// character starts.
fn safe_cut(text: &str, from: usize) -> usize {
    let from = (from..text.len()).find(|i| text.is_char_boundary(*i)).unwrap_or(text.len());
    let tail = &text[from..];
    match tail.find('\n').or_else(|| tail.find('\r')) {
        Some(i) => from + i + 1,
        None => from + tail.find('\x1b').unwrap_or(0),
    }
}

/// Replay must start at the first real line: leading blank lines (from a
/// previous Enter/Ctrl+L redraw) push the login prompt below an empty
/// first line and make the console look like it needs Enter first.
pub fn trim_console_replay(raw: &str) -> String {
    // A Ctrl+L clear inside the buffer means everything before it was
    // wiped from the real screen; replaying it resurrects old output
    // and pushes the prompt below blank lines. Keep only what followed
    // the last clear, and drop blank lines sitting right before the
    // final prompt line.
    let raw_owned;
    let mut raw = raw;
    if let Some(pos) = raw.rfind("\x1b[2J") {
        raw_owned = raw[pos + 4..].to_string();
        raw = &raw_owned;
    }
    let trimmed_end = raw.trim_end_matches(['\r', '\n']);
    if let Some(nl) = trimmed_end.rfind('\n') {
        let (head, tail) = trimmed_end.split_at(nl + 1);
        if !tail.trim().is_empty() {
            let head_trimmed = head.trim_end_matches(|c: char| {
                c == ' ' || c == '\t' || (c.is_control() && c != '\x1b')
            });
            // Only collapse when a blank line really sits before the
            // final line, otherwise this recurses forever on ordinary
            // two-line buffers. A line holding only control echoes is
            // blank too: getty answering the attach fallback prints
            // "\x08 \x08\r\r\r\r\n<host> login: " (captured live from
            // lxc-console), and that echo line pushes the prompt to
            // line two if it survives.
            let last_head_line = head
                .trim_end_matches(['\r', '\n'])
                .rsplit('\n')
                .next()
                .unwrap_or("");
            let blank_before_tail = head.ends_with("\n\n")
                || head.ends_with("\n\r\n")
                || head.ends_with("\r\n\r\n")
                || (!last_head_line.is_empty()
                    && last_head_line
                        .chars()
                        .all(|c| c == ' ' || c == '\t' || (c.is_control() && c != '\x1b')));
            if blank_before_tail && !head_trimmed.is_empty() && head_trimmed.len() < head.len() {
                return trim_console_replay(&format!("{head_trimmed}\r\n{tail}"));
            }
        }
    }
    // Drop leading blank lines even when ANSI sequences (clear screen,
    // cursor show, SGR from a Ctrl+L redraw or getty) sit before or
    // between them; a plain \r\n trim misses those and the prompt
    // lands on line two under an empty first line.
    let mut rest = raw;
    loop {
        let mut t = rest;
        loop {
            if let Some(after) = t.strip_prefix('\x1b') {
                if let Some(csi) = after.strip_prefix('[') {
                    if let Some(end) = csi.find(|c: char| ('@'..='~').contains(&c)) {
                        // Text placed further down is a layout, not blank lines.
                        if moves_cursor(&csi[..=end]) {
                            return t.to_string();
                        }
                        t = &csi[end + csi[end..].chars().next().map_or(1, |c| c.len_utf8())..];
                        continue;
                    }
                } else if let Some(osc) = after.strip_prefix(']') {
                    if let Some(end) = osc.find('\x07') {
                        t = &osc[end + 1..];
                        continue;
                    }
                }
            }
            break;
        }
        // Control echoes count as blank: the live getty stream starts
        // "\x0c\x08 \x08\r\r\r\r\n<host> login: " (Ctrl+L echo, then
        // backspace-space-backspace from Ctrl+U), none of which a plain
        // \r\n trim removes.
        let trimmed = t.trim_start_matches(|c: char| c.is_control() && c != '\x1b');
        if trimmed.starts_with('\x1b') && trimmed.len() < t.len() {
            rest = trimmed;
            continue;
        }
        // A line of only spaces/tabs/control echoes followed by a
        // newline is blank too.
        let blank_line = trimmed
            .find('\n')
            .filter(|&i| {
                trimmed[..i]
                    .chars()
                    .all(|c| c == ' ' || c == '\t' || (c.is_control() && c != '\x1b'))
            })
            .map(|i| &trimmed[i + 1..]);
        match blank_line {
            Some(next) => rest = next,
            None => return trimmed.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_starts_at_first_real_line() {
        assert_eq!(trim_console_replay("\r\n\r\ntester login: "), "tester login: ");
        assert_eq!(trim_console_replay("\n  \n\t\r\nroot@tester:~# "), "root@tester:~# ");
        assert_eq!(trim_console_replay("tester login: "), "tester login: ");
        assert_eq!(trim_console_replay("\r\n"), "");
        assert_eq!(trim_console_replay("\x1b[?25h\r\ntester login: "), "tester login: ");
        assert_eq!(trim_console_replay("\x1b[H\x1b[2J\r\n\x1b[0mroot@tester:~# "), "root@tester:~# ");
        assert_eq!(trim_console_replay("old wide output\r\n\x1b[H\x1b[2J\r\n\r\ntester login: "), "tester login: ");
        assert_eq!(trim_console_replay("cmd\r\nout\r\n\r\n\r\nroot@tester:~# "), "cmd\r\nout\r\nroot@tester:~# ");
        // Byte-exact live getty stream captured from lxc-console:
        // Ctrl+L echo, then Ctrl+U+Enter answer.
        assert_eq!(
            trim_console_replay("\x0c\x08 \x08\r\r\r\r\ngettyprobe login: "),
            "gettyprobe login: "
        );
        assert_eq!(
            trim_console_replay("old\r\n\x08 \x08\r\r\r\r\ntester login: "),
            "old\r\ntester login: "
        );
    }

    #[test]
    fn replay_keeps_a_layout_that_starts_further_down() {
        assert_eq!(trim_console_replay("\x1b[2J\x1b[5;10Hmenu"), "\x1b[5;10Hmenu");
    }

    #[test]
    fn characters_split_between_reads_arrive_whole() {
        let text = "│ äß→🙂 ok\n".repeat(50);
        for size in 1..9 {
            let mut d = Utf8Stream::default();
            let got: String = text.as_bytes().chunks(size).map(|c| d.feed(c)).collect();
            assert_eq!(got, text, "{size}");
            assert_eq!(d.finish(), "");
        }
    }

    #[test]
    fn invalid_bytes_do_not_hold_up_the_rest() {
        let mut d = Utf8Stream::default();
        assert_eq!(d.feed(b"a\xffb\xc3"), "a\u{fffd}b");
        assert_eq!(d.feed(b"(c"), "\u{fffd}(c");
        assert_eq!(d.feed(b"\xf0\x9f"), "");
        assert_eq!(d.finish(), "\u{fffd}");
    }

    fn history(chunks: &[&str]) -> ConsoleHistory {
        let mut h = ConsoleHistory::default();
        chunks.iter().for_each(|c| h.push(c));
        h
    }

    #[test]
    fn full_screen_program_is_shown_again() {
        let h = history(&["$ ls\r\na b\r\n$ htop\r\n", "\x1b[?10", "49h\x1b[?1h\x1b=\x1b[?25l\x1b[H\x1b[2J", "CPU\x1b[3;1HMem"]);
        assert!(h.full_screen());
        assert_eq!(
            h.replay(true, true),
            "$ ls\r\na b\r\n$ htop\r\n\x1b[?1049h\x1b[H\x1b[2JCPU\x1b[3;1HMem\x1b[?1h\x1b[?25l\x1b="
        );
        // Another size: only the state, the program draws the rest.
        assert_eq!(h.replay(false, false), "\x1b[?1049h\x1b[H\x1b[2J\x1b[?1h\x1b[?25l\x1b=");
    }

    #[test]
    fn leaving_a_full_screen_program_leaves_the_shell() {
        let h = history(&["$ vim\r\n\x1b[?1049h\x1b[?1h\x1b[2Jtext", "\x1b[?1l\x1b[?1049l$ ", "\x1b[?2004h"]);
        assert!(!h.full_screen());
        assert_eq!(h.replay(true, true), "$ vim\r\n$ \x1b[?2004h");
    }

    #[test]
    fn modes_survive_trimming_and_an_ended_program_has_none() {
        let mut h = history(&["\x1b[?2004h\r\n\x1b[0mroot@a:~# "]);
        assert_eq!(h.replay(true, true), "root@a:~# \x1b[?2004h");
        h.program_ended();
        assert_eq!(h.replay(true, true), "root@a:~# ");
    }

    #[test]
    fn replay_ends_with_the_unfinished_sequence() {
        assert_eq!(history(&["ab\x1b[3"]).replay(true, true), "ab\x1b[3");
        assert_eq!(history(&["ab\x1b[3", "1mc"]).replay(true, true), "ab\x1b[31mc");
        assert_eq!(history(&["ab\x1b]0;title", " x\x07c"]).replay(true, true), "ab\x1b]0;title x\x07c");
    }

    #[test]
    fn long_output_is_cut_between_lines() {
        let mut h = ConsoleHistory::default();
        for i in 0..20_000 {
            h.push(&format!("\x1b[1;32mline {i}\x1b[0m äöü\r\n"));
        }
        let r = h.replay(true, true);
        assert!(r.len() > NORMAL_CAP / 2 && r.len() <= NORMAL_CAP * 5 / 4, "{}", r.len());
        assert!(r.starts_with("line ") || r.starts_with("\x1b[1;32mline "), "{:?}", &r[..20]);
        assert!(r.ends_with("line 19999\x1b[0m äöü\r\n"));
    }

    #[test]
    fn long_running_full_screen_program_starts_over() {
        let mut h = history(&["$ top\r\n\x1b[?1049h\x1b[H\x1b[2J"]);
        for _ in 0..40_000 {
            h.push("\x1b[2;5H12.3%");
        }
        assert!(h.replay(true, true).ends_with("\x1b[?1049h\x1b[H\x1b[2J") || h.alt_complete);
        h.push(&"x".repeat(ALT_CAP + 1));
        assert_eq!(h.replay(true, true), "$ top\r\n\x1b[?1049h\x1b[H\x1b[2J");
        h.push("\x1b[H\x1b[2Jfresh");
        assert_eq!(h.replay(true, true), "$ top\r\n\x1b[?1049h\x1b[H\x1b[2Jfresh");
    }

    #[test]
    fn visible_text_ignores_sequences() {
        assert!(!has_visible_text("\x1b[?1049h\x1b[31m\r\n \x1b]0;t\x07"));
        assert!(has_visible_text("\x1b[31m$ x"));
    }
}
