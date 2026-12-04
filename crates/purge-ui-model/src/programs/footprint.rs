//! The Footprint view of the Programs page (docs/DESIGN_1_0.md, "Programs and scan intake";
//! mockup rev 4, mockup 09): the visible programs as tiles whose areas are their measured
//! installed bytes, largest first, each with the share its expected leftovers would keep hatched
//! at its foot; the programs too small for a tile of their own as one "N smaller programs" tile,
//! last; and the programs whose size is not measured listed apart, never drawn as a guess.
//! Quarantine bytes are not part of it. The layout itself is the toolkit's treemap (TK-11).

use purge_model::ProgramId;

use super::forecast::ForecastVerdict;
use super::row::ProgramRow;
use super::rules;

/// The most tiles of their own; the rest go in the "smaller programs" tile.
pub const MAX_TILES: usize = 40;
/// A program whose bytes are under this share of the measured total goes in the "smaller
/// programs" tile (the mockup left programs under 1 MB out; TK-11 Final groups them).
pub const MIN_SHARE: f64 = 0.004;

/// One program's tile.
#[derive(Debug, Clone, PartialEq)]
pub struct Tile {
    /// The program.
    pub id: ProgramId,
    /// Its name.
    pub name: String,
    /// Its publisher (the tile's colour).
    pub publisher: String,
    /// Its measured bytes: the tile's area.
    pub bytes: i64,
    /// "312 MB".
    pub size: String,
    /// The share of the tile hatched: expected leftover bytes over installed bytes, at most 1;
    /// 0 when nothing is expected or not known. An estimate.
    pub hatch: f32,
    /// What the list's chip says of its leftovers: "~2.1 GB profile", "Clean", "Not known yet".
    pub leftovers: String,
    /// The tile's accessible name: "<name>, <size>, expected leftovers <leftovers>".
    pub accessible: String,
    /// Its tooltip: "<name> · <size>".
    pub tooltip: String,
}

/// The "N smaller programs" tile.
#[derive(Debug, Clone, PartialEq)]
pub struct Rest {
    /// The programs in it, largest first.
    pub ids: Vec<ProgramId>,
    /// Their bytes together.
    pub bytes: i64,
    /// "12 smaller programs".
    pub label: String,
    /// Their size together.
    pub size: String,
}

/// The Footprint of the visible programs.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Footprint {
    /// The tiles, largest first: the order of the layout and of the keyboard.
    pub tiles: Vec<Tile>,
    /// The smaller programs' tile, after the tiles.
    pub rest: Option<Rest>,
    /// The programs whose size is not measured (yet), in list order.
    pub unknown: Vec<(ProgramId, String)>,
    /// The measured bytes of the visible programs.
    pub total: i64,
}

impl Footprint {
    /// The legend's right part: how many sizes are not known, or nothing.
    pub fn unknown_text(&self) -> Option<String> {
        match self.unknown.len() {
            0 => None,
            1 => Some("1 program's size is not measured yet".to_owned()),
            n => Some(format!("{n} programs' sizes are not measured yet")),
        }
    }
}

/// The legend's left part (TK-12 key beside it).
pub const LEGEND: &str = "Hatched: expected leftovers (estimate, clamped to the tile)";

/// The Footprint of `rows`, the visible programs in list order.
pub fn footprint(rows: &[&ProgramRow]) -> Footprint {
    let mut measured: Vec<&ProgramRow> = Vec::new();
    let mut unknown = Vec::new();
    for r in rows {
        match r.size_bytes() {
            Some(b) if b > 0 => measured.push(r),
            _ => unknown.push((r.id().clone(), r.name().to_owned())),
        }
    }
    // Largest first; the same size keeps the list's order.
    measured.sort_by_key(|r| std::cmp::Reverse(r.size_bytes().unwrap_or(0)));
    let total: i64 = measured.iter().map(|r| r.size_bytes().unwrap_or(0)).sum();
    let mut tiles = Vec::new();
    let mut rest_rows = Vec::new();
    for r in measured {
        let bytes = r.size_bytes().unwrap_or(0);
        let small = total > 0 && (bytes as f64) < total as f64 * MIN_SHARE;
        if tiles.len() < MAX_TILES && !small {
            tiles.push(tile(r, bytes));
        } else {
            rest_rows.push(r);
        }
    }
    // One left over is a tile of its own rather than "1 smaller program".
    if rest_rows.len() == 1 {
        let r = rest_rows.remove(0);
        tiles.push(tile(r, r.size_bytes().unwrap_or(0)));
    }
    let rest = (!rest_rows.is_empty()).then(|| {
        let bytes: i64 = rest_rows.iter().map(|r| r.size_bytes().unwrap_or(0)).sum();
        Rest {
            ids: rest_rows.iter().map(|r| r.id().clone()).collect(),
            bytes,
            label: format!("{} smaller programs", rest_rows.len()),
            size: rules::format_size(bytes),
        }
    });
    Footprint {
        tiles,
        rest,
        unknown,
        total,
    }
}

fn tile(r: &ProgramRow, bytes: i64) -> Tile {
    let size = rules::format_size(bytes);
    let leftovers = r.leftover_chip().text;
    let estimate = match r.verdict() {
        ForecastVerdict::Some | ForecastVerdict::Large => {
            r.forecast().and_then(|f| f.estimate_bytes).unwrap_or(0)
        }
        _ => 0,
    };
    let hatch = if bytes > 0 {
        (estimate as f64 / bytes as f64).clamp(0.0, 1.0) as f32
    } else {
        0.0
    };
    Tile {
        id: r.id().clone(),
        name: r.name().to_owned(),
        publisher: r.publisher().to_owned(),
        bytes,
        accessible: format!(
            "{}, {size}, expected leftovers {}",
            r.name(),
            leftovers.to_lowercase_first()
        ),
        tooltip: format!("{} \u{b7} {size}", r.name()),
        size,
        hatch,
        leftovers,
    }
}

trait LowerFirst {
    fn to_lowercase_first(&self) -> String;
}

impl LowerFirst for String {
    /// "Not known yet" reads "not known yet" after "expected leftovers"; "~2.1 GB profile" stays.
    fn to_lowercase_first(&self) -> String {
        let mut c = self.chars();
        match c.next() {
            Some(f) if f.is_uppercase() && c.clone().next().is_some_and(char::is_lowercase) => {
                f.to_lowercase().chain(c).collect()
            }
            _ => self.clone(),
        }
    }
}
