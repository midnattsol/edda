//! Floating scrollback search bar (`Ctrl+Shift+F`) and Live Filter bar (`Ctrl+Shift+G`).

use std::rc::Rc;

use gpui::{
    Context, Div, FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Stateful, Styled, div, px,
};

use crate::app::{EddaApp, TITLEBAR_HEIGHT};
use crate::i18n::{Language, strings};
use crate::pane::PaneId;
use crate::pty::{SearchMatch, TermLine};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::shadow;
use crate::ui::text_input::TextInput;

type BarAction = Box<dyn Fn(&mut EddaApp, &mut Context<EddaApp>)>;

#[derive(Debug, Clone, Default)]
pub struct SearchState {
    pub input: TextInput,
    pub matches: Vec<SearchMatch>,
    pub current: usize,
    pub use_regex: bool,
    pub case_sensitive: bool,
    pub regex_error: bool,
}

impl SearchState {
    pub fn begin_search(&mut self) -> Option<regex::Regex> {
        // Navigation must never use positions from a previous pane or query.
        self.matches.clear();
        self.current = 0;
        self.regex_error = false;
        let q = self.input.text.trim();
        if !self.use_regex || q.is_empty() {
            return None;
        }
        match regex::RegexBuilder::new(q)
            .case_insensitive(!self.case_sensitive)
            .size_limit(1 << 20)
            .build()
        {
            Ok(re) => Some(re),
            Err(_) => {
                self.regex_error = true;
                None
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct LiveFilterState {
    pub pane_id: PaneId,
    pub input: TextInput,
    pub use_regex: bool,
    pub compiled_regex: Option<regex::Regex>,
    pub regex_error: bool,
    pub(crate) cache: crate::pty::FilterCache,
    pub matched_lines: Rc<Vec<TermLine>>,
    pub total_lines: usize,
    /// Lines scrolled up from the bottom of `matched_lines` (`0` = pinned to latest matches).
    pub scroll_offset: usize,
}

impl LiveFilterState {
    pub fn new(pane_id: PaneId) -> Self {
        Self {
            pane_id,
            input: TextInput::default(),
            use_regex: false,
            compiled_regex: None,
            regex_error: false,
            cache: Default::default(),
            matched_lines: Rc::default(),
            total_lines: 0,
            scroll_offset: 0,
        }
    }

    pub fn recompile_regex(&mut self) {
        self.compiled_regex = None;
        self.regex_error = false;
        let q = self.input.text.trim();
        if !self.use_regex || q.is_empty() {
            return;
        }
        match regex::RegexBuilder::new(q)
            .case_insensitive(true)
            .size_limit(1 << 20)
            .build()
        {
            Ok(re) => self.compiled_regex = Some(re),
            Err(_) => self.regex_error = true,
        }
    }

    /// Scrolls the filtered match list (`delta > 0` scrolls up toward older matches).
    pub fn scroll(&mut self, delta: isize, viewport_rows: usize) -> bool {
        let max_offset = self
            .matched_lines
            .len()
            .saturating_sub(viewport_rows.max(1));
        let next = (self.scroll_offset as isize + delta).clamp(0, max_offset as isize) as usize;
        if next != self.scroll_offset {
            self.scroll_offset = next;
            true
        } else {
            false
        }
    }

    pub fn visible_range(&self, viewport_rows: usize) -> std::ops::Range<usize> {
        let total = self.matched_lines.len();
        let rows = viewport_rows.max(1);
        if total <= rows {
            return 0..total;
        }
        let max_offset = total - rows;
        let offset = self.scroll_offset.min(max_offset);
        let end = total - offset;
        let start = end.saturating_sub(rows);
        start..end
    }
}

fn floating_bar(id: &'static str, width: f32, border_color: Hsla, t: Theme) -> Stateful<Div> {
    div()
        .id(id)
        .absolute()
        .top(px(TITLEBAR_HEIGHT + 10.0))
        .right(px(14.0))
        .w(px(width))
        .h(px(38.0))
        .px(ds::space::md())
        .rounded(ds::radius::lg())
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(border_color)
        .shadow(shadow::popover())
        .flex()
        .items_center()
        .gap(ds::space::md())
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
}

fn bar_input_box(input: &TextInput, placeholder: &'static str, t: Theme) -> Div {
    div()
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .text_size(ds::text::lg())
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.fg_hsla())
        .child(input.render_styled(Some(placeholder), false, t))
}

fn bar_count_label(label: String, is_error: bool, t: Theme) -> Div {
    div()
        .flex_shrink_0()
        .text_size(ds::text::xs())
        .text_color(if is_error {
            t.danger_hsla()
        } else {
            t.muted_hsla()
        })
        .child(SharedString::from(label))
}

fn bar_icon_btn(
    id: &'static str,
    glyph: &'static str,
    t: Theme,
    on_click: BarAction,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(24.0))
        .h(px(24.0))
        .rounded(ds::radius::md())
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .text_size(ds::text::base())
        .text_color(t.fg_hsla().opacity(0.8))
        .hover(move |s| s.bg(t.border_hsla()).text_color(t.fg_hsla()))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                on_click(this, cx);
            }),
        )
        .child(glyph)
}

pub fn render(
    state: &SearchState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(lang);
    let query_empty = state.input.text.is_empty();
    let count_label = if query_empty {
        s.search_type_to_search.to_owned()
    } else if state.regex_error {
        s.filter_regex_invalid.to_owned()
    } else if state.matches.is_empty() {
        "0/0".to_owned()
    } else {
        format!("{}/{}", state.current + 1, state.matches.len())
    };
    let border = if state.regex_error {
        t.danger_hsla()
    } else {
        t.accent_hsla()
    };
    let toggle_pill = |id: &'static str,
                       glyph: &'static str,
                       active: bool,
                       on_click: BarAction,
                       cx: &mut Context<EddaApp>| {
        div()
            .id(id)
            .h(px(22.0))
            .px(ds::space::sm())
            .rounded(ds::radius::md())
            .bg(if active {
                t.accent_hsla().opacity(0.22)
            } else {
                t.bar_hsla()
            })
            .border_1()
            .border_color(if active {
                t.accent_hsla()
            } else {
                t.border_hsla()
            })
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .text_size(ds::text::xs())
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(if active {
                t.accent_hsla()
            } else {
                t.muted_hsla()
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    on_click(this, cx);
                }),
            )
            .child(glyph)
    };

    floating_bar("edda-search-bar", 410.0, border, t)
        .child(bar_input_box(&state.input, s.search_placeholder, t))
        .child(toggle_pill(
            "search-case",
            "Aa",
            state.case_sensitive,
            Box::new(|this, cx| {
                if let Some(st) = this.search.as_mut() {
                    st.case_sensitive = !st.case_sensitive;
                }
                this.refresh_search(cx);
            }),
            cx,
        ))
        .child(toggle_pill(
            "search-regex",
            ".*",
            state.use_regex,
            Box::new(|this, cx| {
                if let Some(st) = this.search.as_mut() {
                    st.use_regex = !st.use_regex;
                }
                this.refresh_search(cx);
            }),
            cx,
        ))
        .child(bar_count_label(
            count_label,
            state.regex_error || (!query_empty && state.matches.is_empty()),
            t,
        ))
        .child(bar_icon_btn(
            "search-prev",
            "↑",
            t,
            Box::new(|this, cx| this.search_step(false, cx)),
            cx,
        ))
        .child(bar_icon_btn(
            "search-next",
            "↓",
            t,
            Box::new(|this, cx| this.search_step(true, cx)),
            cx,
        ))
        .child(bar_icon_btn(
            "search-close",
            "×",
            t,
            Box::new(|this, cx| {
                this.search = None;
                cx.notify();
            }),
            cx,
        ))
}

pub fn render_live_filter(
    state: &LiveFilterState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(lang);
    let query_empty = state.input.text.trim().is_empty();
    let count_label = if query_empty {
        if state.use_regex {
            "Regex".to_owned()
        } else {
            s.filter_title.to_owned()
        }
    } else if state.regex_error {
        s.filter_regex_invalid.to_owned()
    } else {
        format!("{}/{}", state.matched_lines.len(), state.total_lines)
    };
    let accent = t.success_hsla();
    let regex_on = state.use_regex;

    floating_bar("edda-live-filter-bar", 400.0, accent, t)
        .child(
            div()
                .px(ds::space::xs())
                .py(ds::space::xxs())
                .rounded(ds::radius::sm())
                .bg(accent.opacity(0.18))
                .text_size(ds::text::xxs())
                .font_weight(FontWeight::BOLD)
                .text_color(accent)
                .child(s.filter_badge),
        )
        .child(bar_input_box(
            &state.input,
            if regex_on {
                s.filter_regex_placeholder
            } else {
                s.filter_placeholder
            },
            t,
        ))
        .child(
            div()
                .id("filter-regex-toggle")
                .h(px(22.0))
                .px(ds::space::sm())
                .rounded(ds::radius::md())
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .bg(if regex_on {
                    accent.opacity(0.24)
                } else {
                    t.bar_hsla().opacity(0.55)
                })
                .border_1()
                .border_color(if regex_on { accent } else { t.border_hsla() })
                .hover(move |s| s.bg(accent.opacity(0.32)))
                .text_size(ds::text::xs())
                .font_weight(FontWeight::BOLD)
                .text_color(if regex_on { accent } else { t.muted_hsla() })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        this.toggle_live_filter_regex(cx);
                    }),
                )
                .child(".*"),
        )
        .child(bar_count_label(
            count_label,
            state.regex_error || (!query_empty && state.matched_lines.is_empty()),
            t,
        ))
        .child(bar_icon_btn(
            "filter-close",
            "×",
            t,
            Box::new(|this, cx| {
                this.live_filter = None;
                cx.notify();
            }),
            cx,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::TermSpan;
    use crate::theme::TermColor;

    fn make_line(s: &str) -> TermLine {
        TermLine {
            spans: vec![TermSpan {
                text: s.to_owned(),
                fg: TermColor::DefaultFg,
                ..Default::default()
            }],
        }
    }

    #[test]
    fn new_search_discards_old_navigation_before_results_arrive() {
        let mut state = SearchState::default();
        state.input.text = "next".into();
        state.matches.push(SearchMatch { abs_row: 42, start_col: 1, end_col: 3 });
        state.current = 1;
        assert!(state.begin_search().is_none());
        assert!(state.matches.is_empty());
        assert_eq!(state.current, 0);
    }

    #[test]
    fn live_filter_scroll_and_visible_slice_clamp() {
        let mut st = LiveFilterState::new(PaneId(1));
        st.matched_lines = Rc::new((0..10).map(|i| make_line(&format!("line {i}"))).collect());

        // Pinned to bottom: last 4 lines (6, 7, 8, 9).
        let vis = &st.matched_lines[st.visible_range(4)];
        assert_eq!(vis.len(), 4);
        assert_eq!(vis[0].plain_text(), "line 6");
        assert_eq!(vis[3].plain_text(), "line 9");

        // Scroll up by 3 -> lines 3, 4, 5, 6.
        assert!(st.scroll(3, 4));
        assert_eq!(st.scroll_offset, 3);
        let vis = &st.matched_lines[st.visible_range(4)];
        assert_eq!(vis[0].plain_text(), "line 3");
        assert_eq!(vis[3].plain_text(), "line 6");

        // Scroll past top clamps to max_offset (10 - 4 = 6).
        assert!(st.scroll(50, 4));
        assert_eq!(st.scroll_offset, 6);
        assert_eq!(st.matched_lines[st.visible_range(4)][0].plain_text(), "line 0");
        assert!(!st.scroll(1, 4));

        // Scroll back to bottom clamps to 0.
        assert!(st.scroll(-100, 4));
        assert_eq!(st.scroll_offset, 0);
    }
}
