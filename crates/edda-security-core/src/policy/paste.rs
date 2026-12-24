use super::*;

/// Bounded paste inspection summary + sanitized preview safe for confirmation UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteScanResult {
    pub total_bytes: usize,
    pub scanned_bytes: usize,
    pub line_count: usize,
    pub is_multiline: bool,
    pub has_dangerous_control: bool,
    #[serde(default)]
    pub control_char_count: usize,
    pub truncated_scan: bool,
    pub truncated_preview: bool,
    pub preview: String,
}

impl PasteScanResult {
    /// Returns `true` if host paste confirmation rules require prompting for this paste.
    pub fn requires_host_confirmation(
        &self,
        protected: bool,
        settings: &PolicyHostSettings,
    ) -> bool {
        if protected
            && settings.confirm_protected_multiline_paste
            && (self.is_multiline || self.has_dangerous_control || self.truncated_scan)
        {
            return true;
        }
        settings.confirm_all_multiline_paste && (self.is_multiline || self.truncated_scan)
    }
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn is_dangerous_control_char(ch: char) -> bool {
    ch == '\x1b'
        || ch == '\x7f'
        || ((ch as u32) < 0x20 && ch != '\t' && ch != '\n' && ch != '\r')
        || ('\u{0080}'..='\u{009F}').contains(&ch)
}

fn push_escaped_char(out: &mut String, ch: char, chars_used: &mut usize, max_chars: usize) -> bool {
    let escaped: std::borrow::Cow<'static, str> = match ch {
        '\x1b' => std::borrow::Cow::Borrowed("<ESC>"),
        '\x7f' => std::borrow::Cow::Borrowed("<DEL>"),
        c if ('\u{0080}'..='\u{009F}').contains(&c) => {
            std::borrow::Cow::Owned(format!("<U+{:04X}>", c as u32))
        }
        c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => {
            std::borrow::Cow::Owned(format!("<0x{:02X}>", c as u32))
        }
        c => {
            if *chars_used + 1 > max_chars {
                return false;
            }
            out.push(c);
            *chars_used += 1;
            return true;
        }
    };
    let len_chars = escaped.chars().count();
    if *chars_used + len_chars > max_chars {
        return false;
    }
    out.push_str(&escaped);
    *chars_used += len_chars;
    true
}

/// Performs a bounded synchronous scan (`<= 1 MiB`, `<= 4096` lines) and formats a sanitized
/// preview (`<= 12` lines, `<= 1024` UTF-8 chars) escaping `<ESC>` and dangerous C0/C1 control chars.
pub fn scan_and_format_paste_preview(text: &str) -> PasteScanResult {
    let total_bytes = text.len();
    let scan_end = floor_char_boundary(text, PASTE_PRESCAN_MAX_BYTES);
    let scan_slice = &text[..scan_end];
    let mut truncated_scan = scan_end < total_bytes;

    let mut is_multiline = false;
    let mut has_dangerous_control = false;
    let mut control_char_count = 0usize;
    let mut line_count = if scan_slice.is_empty() { 0 } else { 1 };
    let mut scanned_bytes = 0usize;

    let mut preview = String::new();
    let mut preview_chars = 0usize;
    let mut preview_lines = if scan_slice.is_empty() { 0 } else { 1 };
    let mut preview_stopped = false;
    let mut truncated_preview = truncated_scan;

    let mut chars = scan_slice.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        let next_idx = idx + ch.len_utf8();
        if ch == '\r' || ch == '\n' {
            is_multiline = true;
            if ch == '\r' && chars.peek().is_some_and(|(_, next)| *next == '\n') {
                let (lf_idx, _) = chars.next().unwrap_or((next_idx, '\n'));
                scanned_bytes = lf_idx + 1;
            } else {
                scanned_bytes = next_idx;
            }

            if line_count >= PASTE_PRESCAN_MAX_LINES {
                truncated_scan = true;
                truncated_preview = true;
                break;
            }
            line_count += 1;

            if !preview_stopped {
                if preview_lines >= PASTE_PREVIEW_MAX_LINES
                    || preview_chars + 1 > PASTE_PREVIEW_MAX_CHARS
                {
                    preview_stopped = true;
                    truncated_preview = true;
                } else {
                    preview.push('\n');
                    preview_chars += 1;
                    preview_lines += 1;
                }
            }
            continue;
        }

        scanned_bytes = next_idx;
        if is_dangerous_control_char(ch) {
            has_dangerous_control = true;
            control_char_count += 1;
        }

        if !preview_stopped
            && !push_escaped_char(
                &mut preview,
                ch,
                &mut preview_chars,
                PASTE_PREVIEW_MAX_CHARS,
            )
        {
            preview_stopped = true;
            truncated_preview = true;
        }
    }

    PasteScanResult {
        total_bytes,
        scanned_bytes,
        line_count,
        is_multiline,
        has_dangerous_control,
        control_char_count,
        truncated_scan,
        truncated_preview,
        preview,
    }
}
