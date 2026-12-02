//! M6 hooks of the Leftovers page for the assistant (docs/M6_PLAN.md §1.2, §1.4, A3): the untick a
//! warning asks for and its "Tick again", the "AI" mini-badge and the details line. The assistant's
//! pane ([`crate::assist::AssistPane`]) holds what it said; this page only applies the two rules that
//! need the list: a warning never ticks, and "Tick again" restores only what the assistant unticked.

use std::collections::HashMap;

use purge_rpc::methods::CandidateRef;

use super::LeftoversModel;
use crate::assist::AssistMark;

impl LeftoversModel {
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
