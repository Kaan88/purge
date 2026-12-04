//! Expected leftovers per program (the port of `ui/Purge.Client/Model/Forecast.cs`, the forecast part).
//!
//! These are UI-side shapes for `programs.forecast`, a method the engine does not have yet (an engine
//! question in `ui/README.md`): the live engine answers none, and the sample engine answers from
//! `sample-forecast.json`. They are not wire types of `purge-rpc` for that reason. A program with no
//! answer is "not known yet", never "clean".

use purge_model::ProgramId;
use serde::{Deserialize, Serialize};

/// How much a program is expected to leave behind after its own uninstaller ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ForecastVerdict {
    /// Not known.
    #[default]
    Unknown,
    /// Nothing expected.
    Clean,
    /// Some leftovers.
    Some,
    /// Large leftovers.
    Large,
}

/// What one line of "What Purge expects" says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForecastLineKind {
    /// Removed by its uninstaller.
    Removed,
    /// Stays behind.
    Stays,
    /// User data that stays.
    UserData,
    /// A note that is neither: what is not Purge's to remove (the mockup's `q` line, the info glyph
    /// in the faint ink).
    Note,
}

/// One line of "What Purge expects" in the details pane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForecastLine {
    /// What the line says.
    pub kind: ForecastLineKind,
    /// The text.
    pub text: String,
    /// A detail beside it.
    #[serde(default)]
    pub detail: Option<String>,
}

/// What a place of "Where it would be" is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LocationKind {
    /// A folder.
    Folder,
    /// A registry key.
    Key,
}

/// A place the leftovers would be in, with its size (the Footprint view's details pane).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForecastLocation {
    /// A folder or a key.
    pub kind: LocationKind,
    /// The path, short: `AppData\Roaming\Mozilla\Firefox`.
    pub path: String,
    /// Its figure: "2.1 GB", "19 values".
    #[serde(default)]
    pub detail: Option<String>,
}

/// The expected leftovers of one program, from what Purge recorded at install time and knowledge packs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverForecast {
    /// The program.
    pub program_id: ProgramId,
    /// The verdict.
    pub verdict: ForecastVerdict,
    /// Bytes expected to stay; `None` when the size is not known.
    #[serde(default)]
    pub estimate_bytes: Option<i64>,
    /// What stays, e.g. "profile and cache".
    #[serde(default)]
    pub what: Option<String>,
    /// Whether what stays holds user data.
    pub holds_user_data: bool,
    /// The details pane's lines.
    pub lines: Vec<ForecastLine>,
    /// Where what stays would be (the Footprint view's "Where it would be").
    #[serde(default)]
    pub locations: Vec<ForecastLocation>,
}

/// The sample engine's forecasts (`--sample`; `sample-forecast.json`, the C# sample's programs in
/// mockup rev 4's words): what `programs.forecast` would answer for `ids`. The live engine has no
/// `programs.forecast` yet, so a live list stays "Not known yet" (docs/DECISIONS.md, 2026-12-04).
pub fn sample(ids: &[ProgramId]) -> Vec<LeftoverForecast> {
    let all: Vec<LeftoverForecast> =
        serde_json::from_str(include_str!("sample-forecast.json")).unwrap_or_default();
    all.into_iter()
        .filter(|f| ids.contains(&f.program_id))
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_sample_forecasts_read_and_answer_only_what_is_asked() {
        let all: Vec<super::LeftoverForecast> =
            serde_json::from_str(include_str!("sample-forecast.json")).expect("the sample");
        assert_eq!(all.len(), 12);
        let fox = all[1].program_id.clone();
        let got = super::sample(std::slice::from_ref(&fox));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].locations.len(), 3);
        assert!(super::sample(&[]).is_empty());
        // Docker's last line is the mockup's `q` line: a note, not something removed.
        let notes: Vec<&str> = all
            .iter()
            .flat_map(|f| &f.lines)
            .filter(|l| l.kind == super::ForecastLineKind::Note)
            .map(|l| l.text.as_str())
            .collect();
        assert_eq!(
            notes,
            ["Windows features it enabled are not Purge\u{2019}s to remove"]
        );
    }
}
