//! M6 hooks of the Leftovers page for the assistant (docs/M6_PLAN.md §1.2, §1.4, A3): the untick a
//! warning asks for and its "Tick again", the "AI" mini-badge and the details line. The assistant's
//! pane ([`crate::assist::AssistPane`]) holds what it said; this page only applies the two rules that
//! need the list: a warning never ticks, and "Tick again" restores only what the assistant unticked.

use std::collections::HashMap;

use purge_rpc::methods::{CandidateRef, CandidateRow, Warning, row_mark};

use super::{LeftoverItem, LeftoversModel, LeftoversPhase, text};
use crate::assist::AssistMark;

impl LeftoversModel {
    /// Refresh after a broker revision. New rows start unticked and at most Likely. A row that
    /// loses its default tick needs a new user tick.
    pub fn assist_refresh(
        &mut self,
        rows: Vec<CandidateRow>,
        marks: &HashMap<CandidateRef, AssistMark>,
    ) {
        if self.phase != LeftoversPhase::Review {
            return;
        }
        let old: HashMap<_, _> = self
            .items
            .iter()
            .map(|item| (item.candidate_id, item))
            .collect();
        let expanded: HashMap<_, _> = self
            .groups
            .iter()
            .map(|group| (group.name.clone(), group.expanded))
            .collect();
        let mut items = Vec::with_capacity(rows.len());
        for mut row in rows {
            let previous = old.get(&row.candidate_id);
            if previous.is_none()
                || marks
                    .get(&row.candidate_id)
                    .is_some_and(|mark| mark.suggested)
            {
                if row.band == purge_model::Band::Safe {
                    row.band = purge_model::Band::Likely;
                }
                row.preselected = false;
                if row.band == purge_model::Band::Likely {
                    row.warnings.insert(
                        0,
                        Warning {
                            code: row_mark::PRESELECTION_REASON.into(),
                            message: text::ASSISTANT_SUGGESTION_UNTICKED.into(),
                        },
                    );
                }
            }
            let mut item = LeftoverItem::from_row(
                row,
                self.options.describe_label,
                self.options.current_user_sid.as_deref(),
            );
            item.apply_keep(&self.options.keep);
            item.checked = false;
            if let Some(previous) = previous {
                item.initially_ticked = previous.initially_ticked;
                item.default_tick_withheld_on_rescan =
                    previous.default_tick_withheld_on_rescan && item.preselected;
                item.refused = previous.refused;
                item.refusal_reason.clone_from(&previous.refusal_reason);
                let lost_default_tick = previous.preselected && !item.preselected;
                item.checked = previous.checked && item.selectable() && !lost_default_tick;
            }
            items.push(item);
        }
        self.items = items;
        self.explaining = false;
        if self.selected.is_some_and(|id| self.item(&id).is_none()) {
            self.selected = None;
        }
        self.build_groups();
        for group in &mut self.groups {
            if let Some(&open) = expanded.get(&group.name) {
                group.expanded = open;
            }
        }
    }

    /// A warning's untick: unticks the item if it is ticked and records that the assistant did it.
    /// Returns whether the item was ticked and now is not. Never ticks anything.
    pub fn assist_untick(&mut self, id: &CandidateRef) -> bool {
        let Some(item) = self.items.iter_mut().find(|i| &i.candidate_id == id) else {
            return false;
        };
        if !item.checked {
            return false;
        }
        item.checked = false;
        self.assist_unticked.insert(*id);
        true
    }

    /// "Tick again": ticks the item only if the assistant's own warning unticked it, it is still
    /// unticked and it can be ticked, and only once. Returns whether it ticked.
    pub fn assist_undo_untick(&mut self, id: &CandidateRef) -> bool {
        if !self.assist_unticked.remove(id) {
            return false;
        }
        match self.items.iter_mut().find(|i| &i.candidate_id == id) {
            Some(item) if item.selectable() && !item.checked => {
                item.checked = true;
                true
            }
            _ => false,
        }
    }

    /// Whether this warning can still restore a tick.
    pub fn assist_can_retick(&self, id: &CandidateRef) -> bool {
        self.assist_unticked.contains(id)
            && self
                .item(id)
                .is_some_and(|item| item.selectable() && !item.checked)
    }

    /// Whether the item's row shows the "AI" mini-badge.
    pub fn assist_badge(
        &self,
        id: &CandidateRef,
        marks: &HashMap<CandidateRef, AssistMark>,
    ) -> bool {
        self.item(id).is_some() && marks.get(id).is_some_and(AssistMark::badge)
    }

    /// The details line `DAssistNote`: a fixed sentence, on a Likely or user-data item only one that
    /// argues for keeping.
    pub fn assist_note(
        &self,
        id: &CandidateRef,
        marks: &HashMap<CandidateRef, AssistMark>,
    ) -> Option<&'static str> {
        let item = self.item(id)?;
        marks
            .get(id)?
            .note(item.wire_band, item.category, item.is_user_data())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use purge_model::agent::FlagReason;
    use purge_model::{AdviceReason, AdviceVerdict, Band, Category};
    use purge_rpc::methods::{CandidateRef, CandidateRow, ItemKind};

    use super::super::{LeftoverItem, LeftoversModel, LeftoversOptions};
    use crate::assist::{AssistMark, text};

    fn id(n: u64) -> CandidateRef {
        CandidateRef::from_bits(n)
    }

    fn row(n: u64, band: Band, category: Category, pre: bool) -> CandidateRow {
        CandidateRow {
            candidate_id: id(n),
            band,
            kind: ItemKind::File,
            category,
            display_name: format!("C:/Users/tester/AppData/Local/Leftover/{n}"),
            owner_program: None,
            size_bytes: Some(1024),
            warnings: Vec::new(),
            preselected: pre,
        }
    }

    /// A page with: 1 Safe ticked, 2 Safe unticked, 3 Likely unticked, 4 user data unticked.
    fn page() -> LeftoversModel {
        let mut model = LeftoversModel::new(LeftoversOptions::default());
        model.items = [
            row(1, Band::Safe, Category::AppFiles, true),
            row(2, Band::Safe, Category::AppFiles, false),
            row(3, Band::Likely, Category::AppFiles, false),
            row(4, Band::Safe, Category::UserData, false),
        ]
        .into_iter()
        .map(|r| LeftoverItem::from_row(r, None, None))
        .collect();
        model
    }

    fn ticked(model: &LeftoversModel) -> Vec<u64> {
        model
            .items
            .iter()
            .filter(|i| i.checked)
            .map(|i| i.candidate_id.bits())
            .collect()
    }

    #[test]
    fn a_warning_only_unticks_and_tick_again_restores_only_its_own_untick_once() {
        let mut model = page();
        assert_eq!(ticked(&model), [1]);
        // An unticked item or an item not on the page: nothing happens, nothing to tick back.
        assert!(!model.assist_untick(&id(2)));
        assert!(!model.assist_untick(&id(9)));
        assert!(!model.assist_undo_untick(&id(2)));
        assert!(!model.assist_undo_untick(&id(9)));
        assert_eq!(ticked(&model), [1]);
        // The warning unticks 1; "Tick again" ticks it back once.
        assert!(model.assist_untick(&id(1)));
        assert_eq!(ticked(&model), Vec::<u64>::new());
        assert!(model.assist_undo_untick(&id(1)));
        assert_eq!(ticked(&model), [1]);
        assert!(!model.assist_undo_untick(&id(1)));
        // The user unticks it after the warning and ticks it themselves: "Tick again" adds nothing.
        assert!(model.assist_untick(&id(1)));
        model.set_checked(&id(1), true);
        assert!(!model.assist_undo_untick(&id(1)));
        assert_eq!(ticked(&model), [1]);
        // The user's own untick is never undone by "Tick again".
        model.set_checked(&id(1), false);
        assert!(!model.assist_undo_untick(&id(1)));
        assert!(ticked(&model).is_empty());
    }

    #[test]
    fn a_revision_preserves_explicit_ticks_and_never_ticks_new_suggestions() {
        let mut model = page();
        model.phase = super::LeftoversPhase::Review;
        model.set_checked(&id(2), true);
        model.assist_untick(&id(1));
        let marks = [(
            id(9),
            AssistMark {
                suggested: true,
                ..AssistMark::default()
            },
        )]
        .into_iter()
        .collect();
        model.assist_refresh(
            vec![
                row(1, Band::Likely, Category::AppFiles, true),
                row(2, Band::Safe, Category::AppFiles, false),
                row(9, Band::Safe, Category::AppFiles, true),
                row(10, Band::Safe, Category::AppFiles, true),
            ],
            &marks,
        );
        assert_eq!(ticked(&model), [2]);
        let suggested = model.item(&id(9)).unwrap();
        assert_eq!(suggested.wire_band, Band::Likely);
        let unmarked = model.item(&id(10)).unwrap();
        assert_eq!(unmarked.wire_band, Band::Likely);
        assert!(!unmarked.checked);
        for item in [suggested, unmarked] {
            assert_eq!(
                model.unticked_reasons(item),
                [super::text::ASSISTANT_SUGGESTION_UNTICKED]
            );
        }
        assert!(model.assist_can_retick(&id(1)));
    }

    #[test]
    fn an_opinion_that_ends_preselection_requires_a_new_click() {
        let mut model = page();
        model.phase = super::LeftoversPhase::Review;
        model.items[0].evidence.push("old explanation".into());
        model.items[0].blockers.push("old blocker".into());
        model.assist_refresh(
            vec![row(1, Band::Likely, Category::AppFiles, false)],
            &HashMap::new(),
        );
        let item = model.item(&id(1)).unwrap();
        assert!(!item.checked);
        assert!(item.evidence.is_empty() && item.blockers.is_empty());
        assert!(!model.assist_can_retick(&id(1)));
        model.click_row(id(1));
        assert_eq!(ticked(&model), [1]);
    }

    #[test]
    fn the_badge_and_the_note_follow_the_mark_and_guard_likely_and_user_data() {
        let model = page();
        let advice = AssistMark {
            advice: Some((AdviceVerdict::App, AdviceReason::NameMatch)),
            flag: None,
            suggested: false,
        };
        let flag = AssistMark {
            advice: None,
            flag: Some(FlagReason::UserData),
            suggested: false,
        };
        let marks: HashMap<CandidateRef, AssistMark> = [
            (id(1), advice),
            (id(3), advice),
            (id(4), flag),
            (id(9), advice),
        ]
        .into_iter()
        .collect();
        assert!(model.assist_badge(&id(1), &marks));
        assert!(!model.assist_badge(&id(2), &marks));
        assert!(!model.assist_badge(&id(9), &marks), "not on the page");
        let (line, keeps) = text::advice_line(AdviceVerdict::App, AdviceReason::NameMatch);
        assert!(!keeps);
        assert_eq!(model.assist_note(&id(1), &marks), Some(line));
        // On a Likely item an opinion that argues for removing says nothing.
        assert_eq!(model.assist_note(&id(3), &marks), None);
        assert_eq!(
            model.assist_note(&id(4), &marks),
            Some(text::flag_line(FlagReason::UserData))
        );
        assert_eq!(model.assist_note(&id(2), &marks), None);
        assert_eq!(model.assist_note(&id(9), &marks), None);
    }
}
