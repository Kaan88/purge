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
/// programs" tile (the mockup left programs under 1 MB out; TK-11 Final groups them). The
/// toolkit's treemap forms that tile (`Options::group_below`); [`Footprint::group_below`] is the
/// share Purge gives it, this one or more when [`MAX_TILES`] needs it.
pub const MIN_SHARE: f32 = 0.004;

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
    /// Their measured bytes, in the same order: the treemap's weights.
    pub each: Vec<i64>,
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
    /// The share of the measured total under which a program is in [`Footprint::rest`]: the
    /// treemap's `Options::group_below`, under which it forms the same tile from the same
    /// programs (see [`footprint`]).
    pub group_below: f32,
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
    let sizes: Vec<i64> = measured
        .iter()
        .map(|r| r.size_bytes().unwrap_or(0))
        .collect();
    let (small, group_below) = grouping(&sizes);
    let mut tiles = Vec::new();
    let mut rest_rows = Vec::new();
    for (r, small) in measured.into_iter().zip(small) {
        if small {
            rest_rows.push(r);
        } else {
            tiles.push(tile(r, r.size_bytes().unwrap_or(0)));
        }
    }
    let rest = (!rest_rows.is_empty()).then(|| {
        let bytes: i64 = rest_rows.iter().map(|r| r.size_bytes().unwrap_or(0)).sum();
        Rest {
            ids: rest_rows.iter().map(|r| r.id().clone()).collect(),
            each: rest_rows
                .iter()
                .map(|r| r.size_bytes().unwrap_or(0))
                .collect(),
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
        group_below,
    }
}

/// Which of `sizes` (measured bytes, each above 0, largest first) go in the "smaller programs"
/// tile, and the share of the total that the treemap's `Options::group_below` is given for it.
///
/// It is decided with the toolkit's own arithmetic (`treemap::layout`): each size over the
/// largest, their sum in this order, and `g < share * sum` with the share widened from f32; the
/// tile forms only for two or more. So the toolkit's Rest tile holds exactly these programs and
/// the other tiles keep this order. A program under [`MIN_SHARE`] of the total is small; with more
/// than [`MAX_TILES`] left, the share rises until the first program after them that is smaller
/// than the one before it is small too. Programs of the same size stay together, as tiles: the
/// toolkit groups by share alone.
pub fn grouping(sizes: &[i64]) -> (Vec<bool>, f32) {
    let max = sizes.first().map_or(1.0, |b| *b as f64);
    let g: Vec<f64> = sizes.iter().map(|b| *b as f64 / max).collect();
    let sum: f64 = g.iter().sum();
    let small = |g: f64, share: f32| share > 0.0 && g < f64::from(share) * sum;
    let mut group_below = MIN_SHARE;
    if g.iter().filter(|v| !small(**v, group_below)).count() > MAX_TILES
        && let Some(edge) = (MAX_TILES..g.len())
            .find(|&k| g[k] < g[k - 1])
            .map(|k| g[k])
    {
        let mut share = (edge / sum) as f32;
        while !small(edge, share) {
            share = share.next_up();
        }
        group_below = share;
    }
    let grouped = g.iter().filter(|v| small(**v, group_below)).count() >= 2;
    (
        g.iter()
            .map(|v| grouped && small(*v, group_below))
            .collect(),
        group_below,
    )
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
            lower_first(&leftovers)
        ),
        tooltip: format!("{} \u{b7} {size}", r.name()),
        size,
        hatch,
        leftovers,
    }
}

/// "Not known yet" reads "not known yet" after "expected leftovers"; "~2.1 GB profile" stays.
pub(crate) fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) if f.is_uppercase() && c.clone().next().is_some_and(char::is_lowercase) => {
            f.to_lowercase().chain(c).collect()
        }
        _ => s.to_owned(),
    }
}
