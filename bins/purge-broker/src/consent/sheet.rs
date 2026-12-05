//! A [`ConsentView`] as one scrolling sheet: what the toolkit dialog (`super::toolkit`) draws, as
//! [`super::dialog::pages`] is what the TaskDialog draws. Pure, and nothing but a regrouping: every
//! line of the view is in the sheet once, in the view's order, and the sheet adds two headings and
//! no other word. Names and paths went through [`super::text`] when the view was built; nothing here
//! formats one.
//!
//! Where the TaskDialog pages the attention list and folds the other items behind "Show details", the
//! sheet has them all in one list that scrolls: the summary, then the attention entries under their
//! heading, then the other items under theirs. The button that approves, the box and the footer are
//! not in the list; they stay in view below it.

use std::ops::Range;

use super::text::{MARK, NO_GLYPH_NOTE, TITLE, drawable_line, fixed_words_drawable};
use super::view::{ConsentView, Icon};

/// The heading over the other items (the TaskDialog's "Show details" part).
pub const OTHERS_HEADING: &str = "The other items";
/// The holder list, required reading before the move is approved.
pub const CLOSING_HEADING: &str = "Programs and services Purge may close";

/// One line of the sheet's list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A line of the summary.
    Summary(String),
    /// The heading of the attention list, with its count.
    AttentionHeading(String),
    /// An attention entry: never cut, never summarised.
    Attention(String),
    /// One permanent delete with its original location and quarantine location.
    Delete {
        /// The action and original location.
        action: String,
        /// The quarantine location and irreversible warning.
        quarantine: String,
    },
    /// The heading of the other items.
    OthersHeading(String),
    /// One of the other items.
    Other(String),
    /// "and N more of the same kinds".
    More(String),
}

impl Block {
    /// The words of the line.
    pub fn text(&self) -> &str {
        match self {
            Block::Summary(t)
            | Block::AttentionHeading(t)
            | Block::Attention(t)
            | Block::OthersHeading(t)
            | Block::Other(t)
            | Block::More(t) => t,
            Block::Delete { action, .. } => action,
        }
    }

    /// The block's authored text fields, without splitting a field.
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        let second = match self {
            Block::Delete { quarantine, .. } => Some(quarantine.as_str()),
            _ => None,
        };
        std::iter::once(self.text()).chain(second)
    }

    /// Whether this entire block must be viewed before approval can arm.
    pub fn requires_review(&self) -> bool {
        matches!(self, Block::Attention(_) | Block::Delete { .. })
    }

    /// Whether the sheet added the line (a heading), as opposed to a line of the view.
    pub fn is_heading(&self) -> bool {
        matches!(self, Block::AttentionHeading(_) | Block::OthersHeading(_))
    }
}

/// Everything the toolkit dialog says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sheet {
    /// The window title.
    pub title: String,
    /// The icon.
    pub icon: Icon,
    /// The main instruction.
    pub instruction: String,
    /// The list, top to bottom.
    pub blocks: Vec<Block>,
    /// The text of the verification box; `None` for no box.
    pub verification: Option<String>,
    /// The label of the button that approves.
    pub approve: String,
    /// The footer, which carries the confirmation code.
    pub footer: String,
}

/// The heading of the attention list: the TaskDialog's on a dialog of one page.
pub fn attention_heading(total: usize) -> String {
    format!("{MARK} Needs your attention ({total})")
}

/// The sheet of `view`.
pub fn sheet(view: &ConsentView) -> Sheet {
    let mut blocks: Vec<Block> = view.summary.iter().cloned().map(Block::Summary).collect();
    if !view.closing.is_empty() {
        blocks.push(Block::AttentionHeading(CLOSING_HEADING.to_owned()));
        blocks.extend(view.closing.iter().cloned().map(Block::Attention));
    }
    if !view.attention.is_empty() {
        blocks.push(Block::AttentionHeading(attention_heading(
            view.attention.len(),
        )));
        blocks.extend(view.attention.iter().map(|e| match &e.quarantine {
            Some(quarantine) => Block::Delete {
                action: e.text.clone(),
                quarantine: quarantine.clone(),
            },
            None => Block::Attention(e.text.clone()),
        }));
    }
    if !view.others.is_empty() || view.others_more.is_some() {
        blocks.push(Block::OthersHeading(OTHERS_HEADING.to_owned()));
        blocks.extend(view.others.iter().map(|e| Block::Other(e.text.clone())));
        blocks.extend(view.others_more.iter().cloned().map(Block::More));
    }
    Sheet {
        title: TITLE.to_owned(),
        icon: view.icon,
        instruction: view.instruction.clone(),
        blocks,
        verification: view.verification.clone(),
        approve: view.button.clone(),
        footer: view.footer.clone(),
    }
}

impl Block {
    /// The same kind of line with other words.
    fn map_lines(&self, mut map: impl FnMut(&str) -> String) -> Block {
        let text = map(self.text());
        match self {
            Block::Summary(_) => Block::Summary(text),
            Block::AttentionHeading(_) => Block::AttentionHeading(text),
            Block::Attention(_) => Block::Attention(text),
            Block::Delete { quarantine, .. } => Block::Delete {
                action: text,
                quarantine: map(quarantine),
            },
            Block::OthersHeading(_) => Block::OthersHeading(text),
            Block::Other(_) => Block::Other(text),
            Block::More(_) => Block::More(text),
        }
    }
}

impl Sheet {
    /// This sheet for a renderer that draws with a fixed set of fonts (review B1 of
    /// BROKER-CONSENT-UI): every character the set has no glyph for is written as `\u{hex}`
    /// ([`super::text::drawable`]), in every line, the button and the box included, and when one
    /// was, [`NO_GLYPH_NOTE`] ends the summary. The lines, their order and their kinds are the
    /// sheet's own. `has_glyph` is the renderer's answer for one character.
    ///
    /// `None` when the set cannot draw the dialog's own words or an escape
    /// ([`super::text::fixed_words_drawable`]): that renderer must not draw the dialog.
    pub fn drawable(&self, has_glyph: &dyn Fn(char) -> bool) -> Option<Sheet> {
        self.drawable_lines(has_glyph, &|_| Vec::new())
    }

    /// [`Sheet::drawable`] for a renderer that also says which parts of a whole line its layout
    /// would draw with a missing glyph (TK-1, rule 2): `undrawn` is asked about every line, and what
    /// it names is written out too ([`super::text::drawable_line`]). Then it is asked again about
    /// every line of the result, the note included, and the answer is `None` unless it names
    /// nothing: the renderer is never handed a line it says it cannot draw.
    pub fn drawable_lines(
        &self,
        has_glyph: &dyn Fn(char) -> bool,
        undrawn: &dyn Fn(&str) -> Vec<Range<usize>>,
    ) -> Option<Sheet> {
        if !self.has_single_line_fields() || !fixed_words_drawable(has_glyph) {
            return None;
        }
        let mut rewrote = false;
        let mut pass = |text: &str| {
            let out = drawable_line(text, has_glyph, &undrawn(text));
            rewrote |= matches!(out, std::borrow::Cow::Owned(_));
            out.into_owned()
        };
        let mut sheet = Sheet {
            title: pass(&self.title),
            icon: self.icon,
            instruction: pass(&self.instruction),
            blocks: self.blocks.iter().map(|b| b.map_lines(&mut pass)).collect(),
            verification: self.verification.as_deref().map(&mut pass),
            approve: pass(&self.approve),
            footer: pass(&self.footer),
        };
        if rewrote {
            let after_summary = sheet
                .blocks
                .iter()
                .take_while(|b| matches!(b, Block::Summary(_)))
                .count();
            sheet
                .blocks
                .insert(after_summary, Block::Summary(NO_GLYPH_NOTE.to_owned()));
        }
        if sheet.lines().iter().any(|line| !undrawn(line).is_empty()) {
            return None;
        }
        Some(sheet)
    }

    /// Every line the sheet puts in front of the user, in reading order.
    pub fn lines(&self) -> Vec<&str> {
        let mut out: Vec<&str> = vec![&self.title, &self.instruction];
        out.extend(self.blocks.iter().flat_map(Block::lines));
        out.extend(self.verification.as_deref());
        out.push(&self.footer);
        out.push(&self.approve);
        out
    }

    /// Reflow and line breaks come from structure, never from a display field.
    pub(super) fn has_single_line_fields(&self) -> bool {
        self.lines()
            .iter()
            .all(|line| !line.chars().any(char::is_control))
    }
}

#[cfg(test)]
mod tests {
    use super::super::dialog::{PRIMARY, pages};
    use super::super::samples;
    use super::super::text::drawable;
    use super::*;

    #[test]
    fn a_literal_newline_is_visible_to_validation_in_either_delete_field() {
        let mut sheet = sheet(
            &samples::all()
                .into_iter()
                .find(|s| s.name == "delete-now")
                .unwrap()
                .view,
        );
        let block = sheet
            .blocks
            .iter_mut()
            .find(|b| matches!(b, Block::Delete { .. }))
            .unwrap();
        let Block::Delete { action, quarantine } = block else {
            unreachable!()
        };
        action.push_str("\nQuarantine location: forged");
        quarantine.push_str("\nextra");
        assert_eq!(
            sheet
                .lines()
                .iter()
                .filter(|line| line.contains('\n'))
                .count(),
            2
        );
        assert!(!sheet.has_single_line_fields());
        assert!(sheet.drawable(&|_| true).is_none());
    }

    #[test]
    fn the_sheet_requires_review_of_sanitized_holder_names() {
        use purge_model::exec::session::Locker;
        let mut view = samples::all().remove(0).view;
        view.show_closures([(
            Locker {
                pid: 41,
                name: "Editor\u{202e}\nA\u{301}\u{301}\u{301}".into(),
                service: Some("EditSvc\u{200b}".into()),
            },
            Default::default(),
        )]);
        let sheet = sheet(&view);
        assert!(sheet.verification.is_some());
        let notice = super::super::view::SERVICE_RESTART_NOTICE;
        assert!(sheet.blocks.iter().any(|line| line.text() == notice));
        assert!(
            pages(&view)
                .iter()
                .any(|page| page.content.contains(notice))
        );
        assert!(
            sheet
                .blocks
                .iter()
                .any(|line| line.is_heading() && line.text() == CLOSING_HEADING)
        );
        assert!(
            sheet
                .blocks
                .iter()
                .any(|line| matches!(line, Block::Attention(text)
            if text.contains(r"Editor\u{202e}\u{a}A") && text.contains(r"\u{301}")
                && text.contains(r"EditSvc\u{200b}") && text.contains("Stop the service:")
                && !text.contains("PID 41")))
        );
    }

    #[test]
    fn holder_pages_fit_after_escaping_and_a_list_that_cannot_fit_is_refused() {
        use purge_model::exec::session::Locker;
        let names = |n| {
            (1..=n).map(|pid| {
                (
                    Locker {
                        pid,
                        name: format!("Service{}", "\u{202e}".repeat(46)),
                        service: Some(format!("Svc{}", "\u{202e}".repeat(46))),
                    },
                    Default::default(),
                )
            })
        };
        let mut view = samples::all().remove(0).view;
        assert!(view.show_closures(names(35)));
        let pages = pages(&view);
        assert!(
            pages
                .iter()
                .filter(|page| page.content.contains(CLOSING_HEADING))
                .count()
                > 1
        );
        assert!(
            pages
                .iter()
                .all(|page| page.content.encode_utf16().count() <= super::super::view::PAGE_CHARS)
        );
        let contents = pages
            .into_iter()
            .map(|page| page.content)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(contents.matches("Stop the service:").count(), 35);
        assert_eq!(
            contents
                .matches(super::super::view::SERVICE_RESTART_NOTICE)
                .count(),
            1
        );
        let mut capped = samples::all().remove(0).view;
        assert!(!capped.show_closures(names(90)));
        assert!(capped.closing.is_empty());
        assert!(
            capped
                .summary
                .iter()
                .any(|line| line == super::super::view::CLOSURE_LIST_LIMIT)
        );
        assert!(!capped.show_closures([(
            Locker {
                pid: 1,
                name: "\u{202e}".repeat(super::super::text::LINE_COST + 1),
                service: None
            },
            Default::default()
        )]));
    }

    #[test]
    fn app_consent_marks_foreign_accounts_and_sessions_alongside_the_sanitized_name() {
        use purge_model::exec::session::Locker;
        use purge_win::rm::HolderContext;
        let mut view = samples::all().remove(0).view;
        assert!(view.show_closures([
            (
                Locker {
                    pid: 12,
                    name: "System app\u{202e}".into(),
                    service: None
                },
                HolderContext {
                    system: true,
                    other_session: true,
                    ..HolderContext::default()
                }
            ),
            (
                Locker {
                    pid: 13,
                    name: "Second app".into(),
                    service: None
                },
                HolderContext {
                    other_user: true,
                    ..HolderContext::default()
                }
            ),
        ]));
        let all = pages(&view)
            .into_iter()
            .map(|page| page.content)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all.contains(r#""System app\u{202e}" (PID 12) (runs as SYSTEM) (runs in another Windows session)"#), "{all}");
        assert!(
            all.contains(r#""Second app" (PID 13) (runs as another user)"#),
            "{all}"
        );
    }

    /// TK-1 review S1: a code point the Segoe fonts draw as a blank glyph is escaped where the
    /// text enters the view, so the TaskDialog's pages and the toolkit's sheet both show it.
    #[test]
    fn a_blank_glyph_is_escaped_for_both_renderers() {
        let all = samples::all();
        let hostile = all.iter().find(|s| s.name == "hostile").unwrap();
        let paged: String = pages(&hostile.view)
            .iter()
            .flat_map(|p| [p.content.clone(), p.expanded.clone().unwrap_or_default()])
            .collect();
        let lines = sheet(&hostile.view).lines().join("\n");
        for text in [&paged, &lines] {
            assert!(text.contains(r"C:\Program\u{1cbb}Files\Vendor"), "{text}");
            assert!(!text.contains('\u{1cbb}'));
        }
    }

    /// TK-1, rule 2: what the renderer's layout says it cannot draw is written out, the note is
    /// added, and a renderer that still says so of the result gets no sheet.
    #[test]
    fn the_sheet_for_a_layout_escapes_what_it_would_not_draw() {
        let all = |_: char| true;
        let mut sh = sheet(&samples::all()[0].view);
        sh.blocks
            .push(Block::Other("C:\\Mozill\u{430}\u{20dd}".to_owned()));
        // The layout draws the Cyrillic a with its enclosing circle as a missing glyph.
        let pair = |line: &str| -> Vec<Range<usize>> {
            line.find("\u{430}\u{20dd}")
                .map(|at| at..at + 5)
                .into_iter()
                .collect()
        };
        let got = sh.drawable_lines(&all, &pair).unwrap();
        assert_eq!(
            got.blocks.last(),
            Some(&Block::Other(r"C:\Mozill\u{430}\u{20dd}".to_owned()))
        );
        assert_eq!(
            got.blocks
                .iter()
                .filter(|b| **b == Block::Summary(NO_GLYPH_NOTE.to_owned()))
                .count(),
            1
        );
        // Nothing named: the sheet itself.
        assert_eq!(sh.drawable_lines(&all, &|_| Vec::new()), Some(sh.clone()));
        // A layout that cannot draw even the escapes: no sheet.
        assert_eq!(
            sh.drawable_lines(&all, &|l| std::iter::once(0..l.len()).collect()),
            None
        );
    }

    /// The view's own lines, in the order the sheet must keep.
    fn view_lines(v: &ConsentView) -> Vec<&str> {
        let mut out: Vec<&str> = v.summary.iter().map(String::as_str).collect();
        out.extend(
            v.attention
                .iter()
                .flat_map(super::super::view::Entry::lines),
        );
        out.extend(v.others.iter().flat_map(super::super::view::Entry::lines));
        out.extend(v.others_more.as_deref());
        out
    }

    #[test]
    fn the_sheet_is_the_view_regrouped_and_two_headings() {
        for s in samples::all() {
            let v = &s.view;
            let sh = sheet(v);
            let kept: Vec<&str> = sh
                .blocks
                .iter()
                .filter(|b| !b.is_heading())
                .flat_map(Block::lines)
                .collect();
            assert_eq!(kept, view_lines(v), "{}", s.name);
            let headings: Vec<&Block> = sh.blocks.iter().filter(|b| b.is_heading()).collect();
            let mut want = Vec::new();
            if !v.attention.is_empty() {
                want.push(Block::AttentionHeading(format!(
                    "{MARK} Needs your attention ({})",
                    v.attention.len()
                )));
            }
            if !v.others.is_empty() || v.others_more.is_some() {
                want.push(Block::OthersHeading(OTHERS_HEADING.into()));
            }
            assert_eq!(headings, want.iter().collect::<Vec<_>>(), "{}", s.name);
            assert_eq!(sh.title, TITLE);
            assert_eq!(sh.instruction, v.instruction, "{}", s.name);
            assert_eq!(sh.approve, v.button, "{}", s.name);
            assert_eq!(sh.footer, v.footer, "{}", s.name);
            assert_eq!(sh.verification, v.verification, "{}", s.name);
            assert_eq!(sh.icon, v.icon, "{}", s.name);
            assert!(sh.footer.contains(&v.code.to_string()), "{}", s.name);
        }
    }

    /// Review B1: for fonts that have every character the sheet is itself; for fonts that lack
    /// some, each such character is an escape in place, the lines keep their number, order and
    /// kinds, one note is added, and the code in the footer is untouched.
    #[test]
    fn the_sheet_for_fixed_fonts_escapes_what_they_lack_and_nothing_else() {
        let ascii_and_marks = |c: char| c.is_ascii() || "\u{26a0}\u{2022}\u{b7}".contains(c);
        let mut rewritten = 0;
        for s in samples::all() {
            let sh = sheet(&s.view);
            assert_eq!(sh.drawable(&|_| true).as_ref(), Some(&sh), "{}", s.name);
            assert_eq!(sh.drawable(&|_| false), None, "{}", s.name);
            let got = sh.drawable(&ascii_and_marks).unwrap();
            for line in got.lines() {
                assert!(line.chars().all(ascii_and_marks), "{}: {line}", s.name);
            }
            assert_eq!(got.footer, sh.footer, "{}", s.name);
            assert!(got.footer.contains(&s.view.code.to_string()), "{}", s.name);
            assert_eq!((got.title.as_str(), got.icon), (TITLE, sh.icon));
            if got == sh {
                continue;
            }
            rewritten += 1;
            let note = Block::Summary(NO_GLYPH_NOTE.to_owned());
            assert_eq!(
                got.blocks.iter().filter(|b| **b == note).count(),
                1,
                "{}",
                s.name
            );
            let at = got.blocks.iter().position(|b| *b == note).unwrap();
            assert!(
                got.blocks[..at]
                    .iter()
                    .all(|b| matches!(b, Block::Summary(_))),
                "{}",
                s.name
            );
            assert!(
                !matches!(got.blocks.get(at + 1), Some(Block::Summary(_))),
                "{}",
                s.name
            );
            let mut rest = got.blocks.clone();
            rest.remove(at);
            assert_eq!(rest.len(), sh.blocks.len(), "{}", s.name);
            for (new, old) in rest.iter().zip(&sh.blocks) {
                assert_eq!(
                    std::mem::discriminant(new),
                    std::mem::discriminant(old),
                    "{}",
                    s.name
                );
                assert_eq!(
                    new.text(),
                    drawable(old.text(), &ascii_and_marks),
                    "{}",
                    s.name
                );
            }
        }
        assert!(
            rewritten > 0,
            "a sample has a name outside ASCII, or this tests nothing"
        );
    }

    /// Both renderers say the same: every entry the TaskDialog's pages name is in the sheet, and
    /// the sheet names no entry they do not.
    #[test]
    fn the_sheet_and_the_pages_name_the_same_entries() {
        for s in samples::all() {
            let v = &s.view;
            let sh = sheet(v);
            let paged: String = pages(v)
                .iter()
                .flat_map(|p| [p.content.as_str(), p.expanded.as_deref().unwrap_or("")])
                .collect::<Vec<_>>()
                .join("\n");
            for b in sh.blocks.iter().filter(|b| !b.is_heading()) {
                assert!(paged.contains(b.text()), "{}: {:?}", s.name, b.text());
            }
            let last = pages(v).pop().unwrap();
            assert_eq!(last.buttons[0].id, PRIMARY);
            assert_eq!(last.buttons[0].label, sh.approve, "{}", s.name);
            assert_eq!(last.verification, sh.verification, "{}", s.name);
            assert_eq!(
                last.footer.as_deref(),
                Some(sh.footer.as_str()),
                "{}",
                s.name
            );
            assert_eq!(last.instruction, sh.instruction, "{}", s.name);
        }
    }

    #[test]
    fn a_long_attention_list_is_whole_and_in_order() {
        let long = samples::all()
            .into_iter()
            .find(|s| s.name == "quarantine-long")
            .unwrap();
        let sh = sheet(&long.view);
        let attention: Vec<&str> = sh
            .blocks
            .iter()
            .filter_map(|b| match b {
                Block::Attention(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(attention.len(), 200);
        assert_eq!(
            attention,
            long.view
                .attention
                .iter()
                .map(|e| e.text.as_str())
                .collect::<Vec<_>>()
        );
        assert!(
            sh.blocks
                .contains(&Block::AttentionHeading(attention_heading(200)))
        );
    }

    #[test]
    fn no_sample_line_carries_a_control_or_bidi_character() {
        for s in samples::all() {
            for line in sheet(&s.view).lines() {
                for c in line.chars() {
                    let u = c as u32;
                    let bad = c.is_control()
                        || matches!(u, 0x200B..=0x200F | 0x2028..=0x202F | 0x2060..=0x206F | 0xFEFF);
                    assert!(!bad, "{}: {c:?} in {line:?}", s.name);
                }
            }
        }
    }
}
