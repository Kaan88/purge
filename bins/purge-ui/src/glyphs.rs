//! TK-3 seam: the glyphs 1.0 draws (docs/TOOLKIT_REQUESTS.md TK-3). The toolkit's own set, and
//! until the pin has them, the nine new marks and Purge's five on the same 16 grid at stroke 1.25.
//!
//! Every screen takes its glyphs from here, never from `mdshared_ui::glyph` directly. When the pin
//! moves to a toolkit with TK-3, each constant below that the toolkit then has is deleted, and the
//! glob re-export brings the toolkit's in its place: the change is deletions only. A constant
//! declared here shadows a glob-imported one of the same name, so nothing else changes meanwhile.
//!
//! TK-3 is merged on the toolkit's main (d9b4e7c) with these fourteen names and paths, the five
//! of Purge's identical to the ones below; the pin (f70174e) does not have it yet, and moving the
//! pin is its own commit (AGENTS.md rule 5).

pub use mdshared_ui::glyph::*;

// ---- Purge's five (TK-3: "take them from Purge's ui.rs as they are") --------------------------

pub const SHIELD: &str = "M8 1.8l5.2 1.9v4c0 3.2-2.2 5.5-5.2 6.6-3-1.1-5.2-3.4-5.2-6.6v-4z";
pub const LOCK: &str = "M4 7h8a.5 .5 0 0 1 .5 .5v6a.5 .5 0 0 1-.5 .5H4a.5 .5 0 0 1-.5-.5v-6A.5 .5 0 0 1 4 7zM5.5 7V5a2.5 2.5 0 0 1 5 0v2";
pub const FILTER: &str = "M2.5 3h11L9.5 8v5l-3-1.5V8z";
pub const BOX: &str = "M2 3h12v3H2zM3 6v7h10V6M6.500 8.500h3";
pub const GEAR: &str = "M5.800 8a2.200 2.200 0 1 0 4.400 0a2.200 2.200 0 1 0-4.400 0zM8 1.500v2M8 12.500v2M1.500 8h2M12.500 8h2M3.400 3.400l1.400 1.400M11.200 11.200l1.400 1.400M3.400 12.600l1.400-1.400M11.200 4.800l1.400-1.400";

// ---- the nine new marks ---------------------------------------------------------------------
//
// Step 2 draws SPARK (Settings, the Assistant section); the rest come with the steps that draw
// them (Programs, Uninstall, History), so until then they are allowed to be unused.

/// The assistant.
pub const SPARK: &str = "M8 1.8l1.4 4.8 4.8 1.4-4.8 1.4L8 14.2l-1.4-4.8L1.8 8l4.8-1.4z";
#[allow(dead_code)] // Uninstall, plan step 4.
pub const PAUSE: &str = "M5.5 3.5v9M10.5 3.5v9";
#[allow(dead_code)] // plan steps 4 and 5.
pub const CLOCK: &str = "M2 8a6 6 0 1 0 12 0a6 6 0 1 0-12 0zM8 4.6V8l2.3 1.4";
#[allow(dead_code)] // Programs, Footprint, plan step 3.
pub const TREEMAP: &str = "M2.5 2.5h11v11h-11zM8.5 2.5v11M8.5 8.5h5M2.5 9.5h6";
#[allow(dead_code)] // History storage, plan step 5.
pub const DRIVE: &str = "M2.5 9.5h11v3.5h-11zM2.5 9.5l1.8-6h7.4l1.8 6M11 11.3h.6";
#[allow(dead_code)] // registry items, plan steps 4 and 5.
pub const KEY: &str =
    "M10.5 2.5a3 3 0 1 0 0 6a3 3 0 1 0 0-6zM8.3 7.7l-5.8 5.8M4.5 11.5l1.6 1.6M6.5 9.5l1.4 1.4";
#[allow(dead_code)] // the vendor's window, plan step 4.
pub const WINDOW: &str = "M2 3h12v10H2zM2 5.8h12";
#[allow(dead_code)] // partly put back, plan step 5.
pub const HALF: &str = "M2 8a6 6 0 1 0 12 0a6 6 0 1 0-12 0zM8 2v12M8 5h5.2M8 8h6M8 11h5.2";
#[allow(dead_code)] // the Likely band, plan step 4.
pub const DIAMOND: &str = "M8 2.2l5.8 5.8L8 13.8 2.2 8z";

#[cfg(test)]
mod tests {
    use super::*;

    /// The marks drawn here are what the toolkit's own are: path data on the 16 grid (the
    /// toolkit's glyph tests check them again once they move there).
    #[test]
    fn every_local_glyph_is_path_data() {
        for (name, path) in [
            ("SHIELD", SHIELD),
            ("LOCK", LOCK),
            ("FILTER", FILTER),
            ("BOX", BOX),
            ("GEAR", GEAR),
            ("SPARK", SPARK),
            ("PAUSE", PAUSE),
            ("CLOCK", CLOCK),
            ("TREEMAP", TREEMAP),
            ("DRIVE", DRIVE),
            ("KEY", KEY),
            ("WINDOW", WINDOW),
            ("HALF", HALF),
            ("DIAMOND", DIAMOND),
        ] {
            assert!(path.starts_with('M'), "{name}");
            assert!(
                path.chars()
                    .all(|c| c.is_ascii_digit() || " .-MmLlHhVvAaZzCc".contains(c)),
                "{name}"
            );
        }
        // The toolkit's own come through the glob.
        assert_eq!(SIDEBAR, mdshared_ui::glyph::SIDEBAR);
    }
}
