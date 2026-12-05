//! The words of the consent dialog and the rules that keep a name or a path from misleading (design 8
//! and T12).
//!
//! Every name and path the dialog shows goes through [`shown`] or [`quote`], and nothing else puts
//! text from a scan, a program or a journal into the dialog. What [`shown`] does:
//!
//! - control characters (C0, DEL, C1), bidirectional controls, zero-width and other invisible
//!   characters (the braille blank included), line and paragraph separators, every space that is not
//!   a plain space, private-use, non-characters, code points unassigned in Unicode 15.1, and the
//!   double quote are written as `\u{hex}`;
//! - the backslash of a literal `\u{` is written as `\u{5c}`, so that every `\u{` in the dialog is an
//!   escape (review N5);
//! - a plain space is written that way too when it starts or ends a path component or follows another
//!   space, so `Program Files` and `Program Files ` and `Program  Files` do not look alike;
//! - in a word that holds an ASCII letter or digit, every alphanumeric character outside Basic Latin,
//!   the Latin-1 letters, Latin Extended-A and Latin Extended Additional is written that way, so
//!   `Mozill\u{430}` and `Goog\u{217c}e` cannot pass for `Mozilla` and `Google`; a whole word of one
//!   other script is shown as it is;
//! - Mathematical Alphanumeric Symbols, Enclosed Alphanumerics (and their supplement) and Letterlike
//!   Symbols but U+2122 are written that way wherever they are ([`spells_latin`]); so are the
//!   dialog's own marks and the characters that pass for them ([`passes_for_a_mark`]), and every
//!   combining mark without a drawn base or beyond its script's budget ([`mark_budget`]);
//! - in a path (not in a display name: [`Kind`]), the characters of the right-to-left scripts
//!   ([`right_to_left`]) and emoji ([`pictographic`]) are written that way too;
//! - a path whose last component is wholly in a script that borrows Latin shapes while the components
//!   before it are ASCII (a folder under `C:\Vendor` named in Cyrillic letters that read "Apple") is
//!   shown as it is but flagged: the view adds an attention reason;
//! - a component of more than [`NAME_CUT`] characters keeps its first 56 and last 24 and says how
//!   many it left out in between; a whole text over [`LINE_COST`] shown characters keeps both ends the
//!   same way;
//! - [`quote`] puts the text in double quotes, and no quote can occur inside it, so the text cannot
//!   run on into the words around it.
//!
//! [`Flags`] says whether anything was written as an escape or left out; the view turns that into an
//! attention reason, so such an item is listed in full and never folded into "and N more".

mod combining_marks;
mod mark_budget;

/// Window title of every page.
pub const TITLE: &str = "Purge security prompt";
/// Marks an item that needs attention.
pub const MARK: &str = "\u{26A0}";
/// Starts a line of the other items.
pub const BULLET: &str = "\u{2022}";
/// Separates the parts of a line.
pub const SEP: &str = " \u{b7} ";

/// The fixed mark for a leftover found by an assistant-directed probe.
pub(crate) const ASSISTANT_SUGGESTION: &str = "suggested by the assistant";

/// The most characters of one path component or name that are shown.
pub const NAME_CUT: usize = 80;
/// The most characters a whole shown text holds before its middle is left out.
pub const LINE_COST: usize = 400;

const HEAD: usize = 56;
const TAIL: usize = NAME_CUT - HEAD;

/// What [`shown`] had to do to a text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    /// At least one character is written as `\u{...}` because it is hidden, passes for another
    /// one or for one of the dialog's marks, or is stacked: the view makes the item an attention
    /// entry.
    pub escaped: bool,
    /// At least one character of a path is written as `\u{...}` only because it is of a
    /// right-to-left script or an emoji ([`right_to_left`], [`pictographic`]). That alone is no
    /// attention entry (the Fable review of the rules, S1): a Hebrew user's every profile path
    /// would be one. The view adds a line that says what such escapes are.
    pub transcribed: bool,
    /// Something was left out (`[N characters not shown]`).
    pub shortened: bool,
    /// A path's last component is wholly in a script that borrows Latin shapes, while the components
    /// before it are ASCII. The text is shown as it is; the view turns this into an attention reason
    /// (review S6).
    pub look_alike: bool,
}

impl Flags {
    /// Adds what `other` did.
    pub fn merge(&mut self, other: Flags) {
        self.escaped |= other.escaped;
        self.transcribed |= other.transcribed;
        self.shortened |= other.shortened;
        self.look_alike |= other.look_alike;
    }

    /// Whether nothing was done to the text that needs the reader's attention: no escape of
    /// [`Flags::escaped`] and nothing left out. Escapes of [`Flags::transcribed`] alone may be in
    /// it.
    pub fn is_plain(&self) -> bool {
        !self.escaped && !self.shortened
    }
}

/// A text ready for the dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The text: printable, no line break, nothing the dialog could read as markup.
    pub text: String,
    /// What was done to it.
    pub flags: Flags,
}

/// Characters that are never shown as themselves, in either renderer: every name and path of the
/// view goes through [`shown`] or [`shown_line`] before the TaskDialog's pages or the toolkit's sheet
/// are made of it. Beside the controls, the spaces other than U+0020 and the invisible format
/// characters, this covers code points unassigned in Unicode 15.1 and those a system font maps
/// to a glyph with no outline (TK-1 review S1:
/// `segoeui.ttf` and `seguisb.ttf` map the unassigned U+1CBB and U+1CBC to blank glyphs as wide as
/// a letter, so `C:\Program\u{1cbb}Files` would read as `C:\Program Files`). The toolkit dialog's
/// test `blank_glyphs_of_the_segoe_files_are_hidden` draws every code point of the three Segoe
/// files and fails on a blank one that is not here.
pub(crate) fn hidden(c: char) -> bool {
    let u = c as u32;
    c == '"'
        || c.is_control()
        || (c.is_whitespace() && c != ' ')
        || (u & 0xFFFE) == 0xFFFE
        || matches!(
            u,
            0xAD
                | 0x34F
                | 0x61C
                | 0x115F
                | 0x1160
                | 0x17B4
                | 0x17B5
                | 0x180B..=0x180F
                | 0x1CBB..=0x1CBC
                | 0x200B..=0x200F
                | 0x2028..=0x202F
                | 0x205F..=0x206F
                | 0x2800
                | 0x3164
                | 0xE000..=0xF8FF
                | 0xFDD0..=0xFDEF
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFFF
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE0FFF
                | 0xF0000..=0x10FFFF
        )
        || !in_ranges(c, combining_marks::ASSIGNED)
}

/// Characters that draw a letter or a digit, or a word of them, in a shape of its own, and so spell
/// a Latin word that is not one: Letterlike Symbols (U+2100 to U+214F: the Kelvin sign is a K,
/// U+2139 an i, U+212E an e), Enclosed Alphanumerics (U+2460 to U+24FF, circled and parenthesised
/// letters and digits), the Enclosed Alphanumeric Supplement (U+1F100 to U+1F1FF, the regional
/// indicators of flag emoji included) and the Mathematical Alphanumeric Symbols (U+1D400 to
/// U+1D7FF, whole alphabets in bold, italic, script, fraktur, double-struck and monospace). Written
/// as `\u{hex}` wherever they are, in a name or a path, in both renderers (coordinator, 2026-11-28).
///
/// The Fable review of these rules (S6) added the other blocks of letters and digits in shapes of
/// their own: the full-width digits and letters (U+FF10 to U+FF19, U+FF21 to U+FF3A, U+FF41 to
/// U+FF5A), the Roman numerals (U+2160 to U+217F), the squared Latin abbreviations of CJK
/// Compatibility (U+3371 to U+337A, U+3380 to U+33FF) and of Enclosed CJK (U+32CC to U+32CF,
/// U+3250), the modifier letters (U+02B0 to U+02B8, U+02E0 to U+02E4, U+1D2C to U+1D6A) and the
/// superscripts and subscripts (U+2070 to U+209C).
///
/// But U+2122, the trade mark sign: product names carry it, it is not a letter (it ends a word, so
/// it is never part of one the look-alike rule reads), and it is drawn as two small raised letters
/// no plain name has, so it cannot make one name read as another. And U+2116, the numero sign,
/// which Russian folder names use ("\u{2116} 5"): it is a symbol, not a letter, so it ends a word
/// too, and its shape (a capital N with a raised small o) spells no Latin word of its own; inside
/// one it reads as "No", which is what it means. The registered sign U+00AE is Latin-1, not in
/// these blocks, and stays drawn too.
pub(crate) fn spells_latin(c: char) -> bool {
    matches!(
        c as u32,
        0x2B0..=0x2B8
            | 0x2E0..=0x2E4
            | 0x1D2C..=0x1D6A
            | 0x2070..=0x209C
            | 0x2100..=0x2115
            | 0x2117..=0x2121
            | 0x2123..=0x214F
            | 0x2160..=0x217F
            | 0x2460..=0x24FF
            | 0x3250
            | 0x32CC..=0x32CF
            | 0x3371..=0x337A
            | 0x3380..=0x33FF
            | 0xFF10..=0xFF19
            | 0xFF21..=0xFF3A
            | 0xFF41..=0xFF5A
            | 0x1D400..=0x1D7FF
            | 0x1F100..=0x1F1FF
    )
}

/// The dialog's own marks ([`MARK`], [`BULLET`], the middle dot of [`SEP`], the double quote of
/// [`quote`]) and the characters that pass for them. Written as `\u{hex}` in every name and path,
/// in both renderers, so a mark inside a quoted text is never one the dialog wrote (coordinator,
/// 2026-11-28; the Fable review of the rules, S5, added the quotes, bullets, dots and warning signs
/// after U+2E31):
///
/// - dots: U+00B7, U+0387 (the Greek ano teleia, which normalises to U+00B7), U+2024, U+2027,
///   U+2218, U+2219, U+22C5, U+2981, U+2E31, U+2E33, U+30FB, U+FF65, U+A78F, U+1427, U+16EB,
///   U+318D;
/// - bullets: U+2022, U+2023, U+2043, U+25AA, U+25CF, U+25E6, U+26AB, U+2B24, U+1F784;
/// - warning signs: U+26A0, U+203C, U+2621, U+26A1, U+26DB, U+2757, U+25B3, U+2BD1, U+1F6C6;
/// - double quotes: U+02BA, U+02DD, U+02EE, U+05F4, U+201C to U+201F, U+2033, U+2036, U+275D,
///   U+275E, U+3003, U+301D to U+301F, U+FF02.
///
/// But [`joins_words`]: U+00B7 and U+30FB between two letters are drawn.
pub(crate) fn passes_for_a_mark(c: char) -> bool {
    matches!(
        c as u32,
        0xB7 | 0x387
            | 0x2BA
            | 0x2DD
            | 0x2EE
            | 0x5F4
            | 0x1427
            | 0x16EB
            | 0x201C..=0x201F
            | 0x2022..=0x2024
            | 0x2027
            | 0x2033
            | 0x2036
            | 0x203C
            | 0x2043
            | 0x2218
            | 0x2219
            | 0x22C5
            | 0x25AA
            | 0x25B3
            | 0x25CF
            | 0x25E6
            | 0x2621
            | 0x26A0
            | 0x26A1
            | 0x26AB
            | 0x26DB
            | 0x2757
            | 0x275D
            | 0x275E
            | 0x2981
            | 0x2B24
            | 0x2BD1
            | 0x2E31
            | 0x2E33
            | 0x3003
            | 0x301D..=0x301F
            | 0x30FB
            | 0x318D
            | 0xA78F
            | 0xFF02
            | 0xFF65
            | 0x1F6C6
            | 0x1F784
    )
}

/// The two dots of [`passes_for_a_mark`] that join the words of a name: U+00B7 (Catalan `l\u{b7}l`,
/// and the transliterated Chinese name, "\u{54c8}\u{5229}\u{b7}\u{6ce2}\u{7279}") and U+30FB, the
/// katakana middle dot (Japanese writes the parts of a foreign name with it). Drawn when it sits
/// between two letters with no space beside it, so it cannot read as [`SEP`], which has a space on
/// each side; written as `\u{hex}` anywhere else (the Fable review of the rules, S2 and S5). The
/// letters beside it are those of [`joined_letter`]: a faint modifier letter (U+02CC, U+02BC,
/// U+02C8) or the long vowel mark U+30FC is alphabetic but no letter a reader sees beside the dot,
/// so "Vendor \u{2cc}\u{b7}\u{2cc} Safe" would read as the separator (the second Fable review, F1).
fn joins_words(c: char) -> bool {
    matches!(c as u32, 0xB7 | 0x30FB)
}

/// The letters a dot of [`joins_words`] may sit between: a letter of [`latin_like`], hiragana
/// (U+3041 to U+3096), katakana (U+30A1 to U+30FA), CJK ideographs (U+3400 to U+9FFF) and Hangul
/// syllables (U+AC00 to U+D7A3).
fn joined_letter(c: char) -> bool {
    (c.is_alphabetic() && latin_like(c))
        || matches!(
            c as u32,
            0x3041..=0x3096 | 0x30A1..=0x30FA | 0x3400..=0x9FFF | 0xAC00..=0xD7A3
        )
}

/// Characters that pass for a path's separators: U+2044 and U+2215 (slashes), U+2216, U+29F5,
/// U+29F8, U+FE68, U+FF0F and U+FF3C (slashes and backslashes), U+A789, U+FF1A and U+2236 (colons).
/// Written as `\u{hex}` in paths (the Fable review of the rules, N1), so `C:\Vendor\u{2215}x` cannot
/// read as one folder deeper than it is.
fn like_a_separator(c: char) -> bool {
    matches!(
        c as u32,
        0x2044
            | 0x2215
            | 0x2216
            | 0x2236
            | 0x29F5
            | 0x29F8
            | 0xA789
            | 0xFE68
            | 0xFF0F
            | 0xFF1A
            | 0xFF3C
    )
}

/// The characters of the right-to-left scripts: the code points the Unicode Character Database gives
/// a right-to-left bidirectional class by default (`DerivedBidiClass.txt`, R and AL), which is every
/// block of those scripts: U+0590 to U+08FF (Hebrew, Arabic, Syriac, Thaana, NKo, Samaritan,
/// Mandaic and the Arabic supplements; their marks and the Arabic-Indic digits too), U+FB1D to
/// U+FB4F (Hebrew presentation forms), U+FB50 to U+FDCF and U+FDF0 to U+FDFF (Arabic presentation
/// forms A), U+FE70 to U+FEFE (Arabic presentation forms B), U+10800 to U+10FFF and U+1E800 to
/// U+1EFFF (the historic and the newer ones of the supplementary plane). In a path one of them
/// makes the system's bidirectional layout draw the components around it in another order than
/// they have, so `C:\Users\<Hebrew>\x` can read as a different folder. Written as `\u{hex}` in
/// paths, never in display names: a name in Hebrew or Arabic reads as before (coordinator,
/// 2026-11-28).
pub(crate) fn right_to_left(c: char) -> bool {
    matches!(
        c as u32,
        0x590..=0x8FF
            | 0xFB1D..=0xFB4F
            | 0xFB50..=0xFDCF
            | 0xFDF0..=0xFDFF
            | 0xFE70..=0xFEFE
            | 0x10800..=0x10FFF
            | 0x1E800..=0x1EFFF
    )
}

/// Emoji: the Extended_Pictographic property of Unicode 15.1 (`emoji-data.txt`) and the skin tone
/// modifiers U+1F3FB to U+1F3FF, but for U+00A9, U+00AE and U+2122, which draw as text and are in
/// real product folders' names. Written as `\u{hex}` in paths and kept in display names
/// (coordinator, 2026-11-28): a picture in a path is not something a reader compares letter by
/// letter, and the toolkit dialog draws it in monochrome where the TaskDialog draws it in colour.
pub(crate) fn pictographic(c: char) -> bool {
    matches!(
        c as u32,
        0x203C
            | 0x2049
            | 0x2139
            | 0x2194..=0x2199
            | 0x21A9..=0x21AA
            | 0x231A..=0x231B
            | 0x2328
            | 0x2388
            | 0x23CF
            | 0x23E9..=0x23F3
            | 0x23F8..=0x23FA
            | 0x24C2
            | 0x25AA..=0x25AB
            | 0x25B6
            | 0x25C0
            | 0x25FB..=0x25FE
            | 0x2600..=0x2605
            | 0x2607..=0x2612
            | 0x2614..=0x2685
            | 0x2690..=0x2705
            | 0x2708..=0x2712
            | 0x2714
            | 0x2716
            | 0x271D
            | 0x2721
            | 0x2728
            | 0x2733..=0x2734
            | 0x2744
            | 0x2747
            | 0x274C
            | 0x274E
            | 0x2753..=0x2755
            | 0x2757
            | 0x2763..=0x2767
            | 0x2795..=0x2797
            | 0x27A1
            | 0x27B0
            | 0x27BF
            | 0x2934..=0x2935
            | 0x2B05..=0x2B07
            | 0x2B1B..=0x2B1C
            | 0x2B50
            | 0x2B55
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0x1F000..=0x1F0FF
            | 0x1F10D..=0x1F10F
            | 0x1F12F
            | 0x1F16C..=0x1F171
            | 0x1F17E..=0x1F17F
            | 0x1F18E
            | 0x1F191..=0x1F19A
            | 0x1F1AD..=0x1F1E5
            | 0x1F201..=0x1F20F
            | 0x1F21A
            | 0x1F22F
            | 0x1F232..=0x1F23A
            | 0x1F23C..=0x1F23F
            | 0x1F249..=0x1F3FA
            | 0x1F3FB..=0x1F3FF
            | 0x1F400..=0x1F53D
            | 0x1F546..=0x1F64F
            | 0x1F680..=0x1F6FF
            | 0x1F774..=0x1F77F
            | 0x1F7D5..=0x1F7FF
            | 0x1F80C..=0x1F80F
            | 0x1F848..=0x1F84F
            | 0x1F85A..=0x1F85F
            | 0x1F888..=0x1F88F
            | 0x1F8AE..=0x1F8FF
            | 0x1F90C..=0x1F93A
            | 0x1F93C..=0x1F945
            | 0x1F947..=0x1FAFF
            | 0x1FC00..=0x1FFFD
    )
}

fn in_ranges(c: char, ranges: &[(u32, u32)]) -> bool {
    let cp = c as u32;
    let i = ranges.partition_point(|&(_, end)| end < cp);
    ranges.get(i).is_some_and(|&(start, _)| start <= cp)
}

/// Unicode 15.1 Mn/Me, Mc with a nonzero combining class (including musical stems and several
/// viramas), Tibetan rnam bcad, and spacing signs in the script-specific sequences.
fn combining(c: char) -> bool {
    c == '\u{f7f}'
        || in_ranges(c, combining_marks::NON_SPACING_AND_ENCLOSING)
        || in_ranges(c, combining_marks::ATTACHING_SPACING)
        || mark_budget::script_mark(c)
}

/// Enclosing marks are escaped even as the first mark, as is U+20E1 (the left-right arrow above).
fn enclosing(c: char) -> bool {
    c == '\u{20e1}' || in_ranges(c, combining_marks::ENCLOSING)
}

/// What a text is, for the rules that hold in a path and not in a display name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A display name: a program's name, a signer's. Right-to-left scripts and emoji are drawn.
    Name,
    /// A path, a registry key, a command line, an identifier: everything that is not a display
    /// name. Right-to-left characters and emoji are written as `\u{hex}`.
    Path,
}

/// Letters of blocks whose shapes can pass for Latin ones (review S6 added the small Roman numerals,
/// the dental click, Lisu, Cherokee small letters and the phonetic small capitals).
fn borrows_latin_shapes(c: char) -> bool {
    matches!(
        c as u32,
        0x1C0
            | 0x250..=0x2AF
            | 0x370..=0x3FF
            | 0x400..=0x52F
            | 0x531..=0x58F
            | 0x1C80..=0x1C8F
            | 0x13A0..=0x13FF
            | 0x2100..=0x214F
            | 0x2170..=0x217F
            | 0x2C80..=0x2CFF
            | 0xA4D0..=0xA4FF
            | 0xA640..=0xA69F
            | 0xAB70..=0xABBF
            | 0xFF01..=0xFF5E
            | 0x1D00..=0x1D7F
            | 0x1D400..=0x1D7FF
    )
}

/// Whether a character may be shown as itself in a word that also holds an ASCII letter or digit:
/// Basic Latin (letters and digits), the Latin-1 letters, Latin Extended-A and Latin Extended
/// Additional (review S6). But U+0138 (kra, which passes for a k) and U+017F (the long s, which
/// passes for an f): no living language writes them (the Fable review of the rules, N2). U+0131,
/// the dotless i, stays: Turkish and Azerbaijani write it in most words.
fn latin_like(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || (c.is_alphabetic()
            && matches!(c as u32, 0xC0..=0xFF | 0x100..=0x17F | 0x1E00..=0x1EFF)
            && !matches!(c as u32, 0x138 | 0x17F))
}

/// For each character, whether it sits in a word that holds an ASCII letter or digit and is an
/// alphanumeric character outside the Latin allow-list of [`latin_like`] (review S6). A word is a
/// run of letters, digits and combining marks: a mark does not end it, so `Mozill`, a dot below and
/// a Cyrillic a are one word (the Fable review of the rules, S3).
fn look_alike_in_word(chars: &[char]) -> Vec<bool> {
    let mut out = vec![false; chars.len()];
    let mut start = 0;
    while start < chars.len() {
        if !chars[start].is_alphanumeric() {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < chars.len() && (chars[end].is_alphanumeric() || combining(chars[end])) {
            end += 1;
        }
        let word = &chars[start..end];
        if word.iter().any(char::is_ascii_alphanumeric) {
            for (i, c) in word.iter().enumerate() {
                out[start + i] = c.is_alphanumeric() && !latin_like(*c);
            }
        }
        start = end;
    }
    out
}

/// Whether every alphanumeric character of `comp` is in a block that borrows Latin shapes, and there
/// is at least one.
fn wholly_look_alike(comp: &str) -> bool {
    let mut alnum = 0usize;
    for c in comp.chars().filter(|c| c.is_alphanumeric()) {
        if !borrows_latin_shapes(c) {
            return false;
        }
        alnum += 1;
    }
    alnum > 0
}

fn escape(c: char) -> String {
    format!("\\u{{{:x}}}", c as u32)
}

/// Whether `rest` starts with a literal `\u{`: text from outside that reads as an escape Purge
/// wrote (review N5). Its backslash is written as `\u{5c}`, so that every `\u{` in the dialog is
/// one of Purge's escapes and stands for the one character it names: a key named `u{430}` under
/// `HKCU\Software` reads `HKCU\Software\u{5c}u{430}`, not as a Cyrillic letter, and a name cannot
/// pass a word off as a character the font did not have ([`NO_GLYPH_NOTE`]).
fn starts_literal_escape(rest: &[char]) -> bool {
    matches!(rest, ['\\', 'u', '{', ..])
}

/// The text left out in the middle of a shown text.
pub fn left_out(n: usize) -> String {
    if n == 1 {
        "[1 character not shown]".to_owned()
    } else {
        format!("[{n} characters not shown]")
    }
}

/// One path component (or a whole name) as pieces of one shown character each; at most
/// [`NAME_CUT`] of them plus the marker.
fn component(comp: &str, kind: Kind, flags: &mut Flags, cut: bool) -> Vec<String> {
    let chars: Vec<char> = comp.chars().collect();
    let look_alike = look_alike_in_word(&chars);
    let first_visible = chars.iter().position(|c| *c != ' ');
    let last_visible = chars.iter().rposition(|c| *c != ' ');
    let mut out: Vec<String> = Vec::with_capacity(chars.len().min(NAME_CUT + 1));
    // Index of the drawn letter or digit immediately before the current run of marks.
    let mut base: Option<usize> = None;
    let between_letters = |i: usize| {
        i > 0 && joined_letter(chars[i - 1]) && chars.get(i + 1).is_some_and(|n| joined_letter(*n))
    };
    for (i, &c) in chars.iter().enumerate() {
        // Escapes that make the item an attention entry, and those that only write a path's
        // right-to-left letters and emoji out (S1).
        let mut strict = if c == ' ' {
            first_visible.is_none_or(|f| i < f)
                || last_visible.is_none_or(|l| i > l)
                || chars[i - 1] == ' '
        } else {
            hidden(c)
                || spells_latin(c)
                || (passes_for_a_mark(c) && !(joins_words(c) && between_letters(i)))
                || enclosing(c)
                || (kind == Kind::Path && like_a_separator(c))
                || look_alike[i]
                || starts_literal_escape(&chars[i..])
        };
        let soft = kind == Kind::Path && (right_to_left(c) || pictographic(c));
        if combining(c) {
            strict |= !base.is_some_and(|b| {
                mark_budget::draws(chars[b], &chars[b + 1..i], c, chars.get(i + 1).copied())
            });
            // Never let a mark attach to the closing brace of an escape.
            if strict || soft {
                base = None;
            }
        } else {
            base = (!strict && !soft && c.is_alphanumeric()).then_some(i);
        }
        if strict {
            flags.escaped = true;
            out.push(escape(c));
        } else if soft {
            flags.transcribed = true;
            out.push(escape(c));
        } else {
            out.push(c.to_string());
        }
    }
    if cut && out.len() > NAME_CUT {
        let left_out_n = out.len() - NAME_CUT;
        let tail = out.split_off(out.len() - TAIL);
        out.truncate(HEAD);
        out.push(left_out(left_out_n));
        out.extend(tail);
        flags.shortened = true;
    }
    out
}

/// What a piece costs of [`LINE_COST`]: one for an escape, as [`NAME_CUT`] counts it (the Fable
/// review of the rules, S1: a path of 50 Hebrew letters is not 400 characters long), its
/// characters for anything else.
fn cost(piece: &str) -> usize {
    if piece.starts_with("\\u{") {
        1
    } else {
        piece.chars().count()
    }
}

/// Keeps both ends of a text whose pieces are together longer than [`LINE_COST`] characters.
fn cap_line(pieces: &mut Vec<String>, flags: &mut Flags) {
    let total: usize = pieces.iter().map(|p| cost(p)).sum();
    if total <= LINE_COST {
        return;
    }
    let half = LINE_COST / 2 - 20;
    let mut head = 0;
    let mut used = 0;
    while head < pieces.len() && used + cost(&pieces[head]) <= half {
        used += cost(&pieces[head]);
        head += 1;
    }
    let mut tail = pieces.len();
    used = 0;
    while tail > head && used + cost(&pieces[tail - 1]) <= half {
        used += cost(&pieces[tail - 1]);
        tail -= 1;
    }
    let tail_pieces = pieces.split_off(tail);
    pieces.truncate(head);
    pieces.push(left_out(tail - head));
    pieces.extend(tail_pieces);
    flags.shortened = true;
}

/// A path for the dialog (see the module docs), or any text that is not a display name. `\` and
/// `/` end a component.
pub fn shown(text: &str) -> Shown {
    shown_as(text, Kind::Path)
}

/// A display name for the dialog: [`shown`] with the rules of [`Kind::Name`].
pub fn shown_name(text: &str) -> Shown {
    shown_as(text, Kind::Name)
}

/// [`shown`] or [`shown_name`].
pub fn shown_as(text: &str, kind: Kind) -> Shown {
    let mut flags = Flags::default();
    let mut pieces: Vec<String> = Vec::new();
    let mut parts: Vec<(&str, &str)> = Vec::new();
    for part in text.split_inclusive(['\\', '/']) {
        match part.strip_suffix(['\\', '/']) {
            Some(comp) => parts.push((comp, &part[comp.len()..])),
            None => parts.push((part, "")),
        }
    }
    // A path whose last component is wholly in a look-alike script, while the components before it
    // are ASCII, is shown as it is and flagged (review S6).
    if let Some(last) = parts.iter().rposition(|(comp, _)| !comp.is_empty()) {
        if last > 0
            && parts[..last].iter().all(|(comp, _)| comp.is_ascii())
            && wholly_look_alike(parts[last].0)
        {
            flags.look_alike = true;
        }
    }
    for (k, &(comp, sep)) in parts.iter().enumerate() {
        pieces.extend(component(comp, kind, &mut flags, true));
        if sep.is_empty() {
            continue;
        }
        // A separator that starts a literal `\u{` with the next component (review N5).
        if sep == "\\"
            && parts
                .get(k + 1)
                .is_some_and(|(next, _)| next.starts_with("u{"))
        {
            flags.escaped = true;
            pieces.push(escape('\\'));
        } else {
            pieces.push(sep.to_owned());
        }
    }
    cap_line(&mut pieces, &mut flags);
    Shown {
        text: pieces.concat(),
        flags,
    }
}

/// Free text for the dialog: the same escapes as [`shown`], but `\` and `/` do not end a component, so
/// a command's arguments (`/S /D=C:\x`) are one piece, and only the whole text is cut ([`LINE_COST`]).
/// A command line holds paths: it has the rules of [`Kind::Path`].
pub fn shown_line(text: &str) -> Shown {
    shown_line_as(text, Kind::Path)
}

/// [`shown_line`] with the rules of `kind`.
pub fn shown_line_as(text: &str, kind: Kind) -> Shown {
    let mut flags = Flags::default();
    let mut pieces = component(text, kind, &mut flags, false);
    cap_line(&mut pieces, &mut flags);
    Shown {
        text: pieces.concat(),
        flags,
    }
}

/// [`shown_line`] in double quotes.
pub fn quote_line(text: &str) -> Shown {
    let mut s = shown_line(text);
    s.text = format!("\"{}\"", s.text);
    s
}

/// [`shown_line_as`] with [`Kind::Name`], in double quotes: a free-text name (a signer's).
pub fn quote_line_name(text: &str) -> Shown {
    let mut s = shown_line_as(text, Kind::Name);
    s.text = format!("\"{}\"", s.text);
    s
}

/// [`shown`] in double quotes.
pub fn quote(text: &str) -> Shown {
    let mut s = shown(text);
    s.text = format!("\"{}\"", s.text);
    s
}

/// [`shown_name`] in double quotes: a program's display name.
pub fn quote_name(text: &str) -> Shown {
    let mut s = shown_name(text);
    s.text = format!("\"{}\"", s.text);
    s
}

/// `1,234,567`.
pub fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `1 item`, `2 items`, `5,000 items`.
pub fn count(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", grouped(n), if n == 1 { one } else { many })
}

/// `1 byte`, `512 bytes`, `1.5 KB`, `2.0 GB` (powers of 1024, one decimal, rounded down).
pub fn size(bytes: u64) -> String {
    if bytes < 1024 {
        return count(bytes, "byte", "bytes");
    }
    let mut unit = 1u128 << 10;
    for name in ["KB", "MB", "GB", "TB", "PB"] {
        if u128::from(bytes) < unit << 10 || name == "PB" {
            let tenths = u128::from(bytes) * 10 / unit;
            return format!("{}.{} {name}", tenths / 10, tenths % 10);
        }
        unit <<= 10;
    }
    unreachable!("the loop returns at PB")
}

/// A moment the broker read from its own records, written `2026-12-21` or `2026-12-21 14:05 UTC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// Year.
    pub year: u16,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of the month.
    pub day: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
}

impl Stamp {
    /// `2026-12-21`.
    pub fn date(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// `2026-12-21 14:05 UTC`.
    pub fn date_time(&self) -> String {
        format!("{} {:02}:{:02} UTC", self.date(), self.hour, self.minute)
    }
}

/// What a sheet says when [`drawable`] wrote a character as an escape.
pub const NO_GLYPH_NOTE: &str =
    "Characters this window has no font for are shown as \\u{...}; they are part of the name.";

/// The characters the dialog's own words and every escape are made of: printable ASCII and the
/// three marks. [`drawable`] never rewrites them; [`fixed_words_drawable`] is the check that it
/// need not.
fn fixed(c: char) -> bool {
    // View-authored line breaks are layout. Path text has already been escaped by `shown`.
    c == '\n' || (' '..='~').contains(&c) || [MARK, BULLET, SEP].iter().any(|m| m.contains(c))
}

/// Whether a renderer can draw the dialog's own words and every escape: it has a glyph for each
/// printable ASCII character and for the three marks. A renderer that cannot must not draw the
/// dialog at all (the broker asks with the TaskDialog): an escape it cannot draw says nothing.
pub fn fixed_words_drawable(has_glyph: &dyn Fn(char) -> bool) -> bool {
    ('!'..='~')
        .chain([MARK, BULLET, SEP].iter().flat_map(|m| m.chars()))
        .filter(|c| *c != ' ')
        .all(has_glyph)
}

/// `text`, which is ready for the dialog, for a renderer that draws with a fixed set of fonts
/// (review B1 of BROKER-CONSENT-UI): every character the set has no glyph for is written as
/// `\u{hex}`, as [`shown`] writes a hidden one. Nothing is then drawn as an empty box, as nothing,
/// or with a font that was found by a name anybody can register. `has_glyph` is the renderer's
/// answer for one character; it is not asked about the characters of [`fixed`].
///
/// It is the renderer's pass and not [`shown`]'s: the TaskDialog draws the same view with the
/// system's own fallback and shows these characters as they are.
///
/// A literal `\u{` (review N5) is not this pass's to escape: here it cannot be told from an escape
/// [`shown`] wrote, and both renderers must show it the same. [`shown`] and [`shown_line`] write
/// its backslash as `\u{5c}` where the text enters the view, so every `\u{` this pass sees is an
/// escape, and this pass leaves escapes alone.
pub fn drawable<'a>(text: &'a str, has_glyph: &dyn Fn(char) -> bool) -> std::borrow::Cow<'a, str> {
    drawable_line(text, has_glyph, &[])
}

/// [`drawable`] for a renderer that can also say which parts of a whole line it would not draw:
/// `undrawn` is the byte ranges of `text` its layout draws with a missing glyph (TK-1: a letter and
/// a combining mark that no single font has together are such a range, although each has a glyph
/// alone). A character that is not one of [`fixed`] is written as `\u{hex}` when `has_glyph` says
/// no to it alone, or when it is inside one of the ranges; the characters of [`fixed`] are never
/// rewritten, wherever they are. A range is a whole cluster, so the marks that went with an escaped
/// letter are escaped with it, and what is left of the cluster is characters of [`fixed`], which
/// the renderer draws alone.
pub fn drawable_line<'a>(
    text: &'a str,
    has_glyph: &dyn Fn(char) -> bool,
    undrawn: &[std::ops::Range<usize>],
) -> std::borrow::Cow<'a, str> {
    let keeps =
        |i: usize, c: char| fixed(c) || (has_glyph(c) && !undrawn.iter().any(|r| r.contains(&i)));
    if text.char_indices().all(|(i, c)| keeps(i, c)) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for (i, c) in text.char_indices() {
        if keeps(i, c) {
            out.push(c);
        } else {
            out.push_str(&escape(c));
        }
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A renderer with the Latin fonts only: Basic Latin, Latin-1, Latin Extended-A and the marks.
    fn latin_only(c: char) -> bool {
        (c as u32) < 0x180 || [MARK, BULLET, SEP].iter().any(|m| m.contains(c))
    }

    #[test]
    fn what_the_fonts_cannot_draw_is_written_as_an_escape() {
        // Nothing to do: the same text, not a copy.
        for plain in [
            r"C:\Program Files\Mozilla Firefox",
            "Caf\u{e9} M\u{fc}nchen",
            "\u{26a0} Needs your attention (3)",
            "\u{2022} HKLM\\SOFTWARE\\Vendor \u{b7} 12 values",
            r"Mozill\u{430}",
            "",
        ] {
            let got = drawable(plain, &latin_only);
            assert!(matches!(got, std::borrow::Cow::Borrowed(_)), "{plain}");
            assert_eq!(got, plain);
        }
        // A name in a script the fonts do not have: each character, in order, and nothing else.
        assert_eq!(
            drawable("C:\\\u{65e5}\u{672c}\\app \u{1f600}.exe", &latin_only),
            r"C:\\u{65e5}\u{672c}\app \u{1f600}.exe"
        );
        assert_eq!(
            drawable(
                "\u{42f}\u{43d}\u{434}\u{435}\u{43a}\u{441} Browser",
                &latin_only
            ),
            r"\u{42f}\u{43d}\u{434}\u{435}\u{43a}\u{441} Browser"
        );
        // A font that claims nothing still leaves the dialog's own characters alone: they are
        // what `fixed_words_drawable` answers for.
        let nothing = |_: char| false;
        assert_eq!(
            drawable("\u{26a0} a\u{e9}b \u{b7} \"x\"", &nothing),
            "\u{26a0} a\\u{e9}b \u{b7} \"x\""
        );
        // An escape is made of characters that are never rewritten: a second pass changes nothing.
        let once = drawable("\u{65e5}\u{e9}", &nothing).into_owned();
        assert_eq!(drawable(&once, &nothing), once);
    }

    /// TK-1, rule 2: what the renderer's layout of the whole line would not draw is written out by
    /// whole clusters, though each character has a glyph alone; the fixed characters stay.
    #[test]
    fn what_the_layout_of_a_line_cannot_draw_is_written_as_an_escape() {
        // One range of a line, as the renderer's layout names it.
        let one = |r: std::ops::Range<usize>| vec![r];
        let all = |_: char| true;
        // A Cyrillic a and U+20DD (bytes 6..11), which no single font has together.
        let line = "Mozill\u{430}\u{20dd}.exe";
        assert_eq!(
            drawable_line(line, &all, &one(6..11)),
            r"Mozill\u{430}\u{20dd}.exe"
        );
        // A range that holds a fixed character: it is drawn alone, so it stays.
        assert_eq!(drawable_line("e\u{20dd}x", &all, &one(0..4)), r"e\u{20dd}x");
        // No range and every glyph: the same text, not a copy.
        let got = drawable_line(line, &all, &[]);
        assert!(matches!(got, std::borrow::Cow::Borrowed(_)));
        // Both rules at once: one character alone, two by their cluster.
        assert_eq!(
            drawable_line("\u{65e5}\u{430}\u{301}", &|c| c != '\u{65e5}', &one(3..7)),
            r"\u{65e5}\u{430}\u{301}"
        );
        // A second pass over the escaped text changes nothing.
        let once = drawable_line(line, &all, &one(6..11)).into_owned();
        assert_eq!(drawable_line(&once, &all, &[]), once);
    }

    /// Review N5: a literal `\u{` from outside cannot pass for one of Purge's escapes, in either
    /// renderer, and the fixed-font pass leaves what `shown` wrote alone.
    #[test]
    fn a_literal_escape_is_escaped_where_the_text_enters() {
        let sh = shown(r"HKCU\Software\u{430}");
        assert_eq!(sh.text, r"HKCU\Software\u{5c}u{430}");
        assert!(sh.flags.escaped);
        let sh = shown(r"C:\Vendor\u{41}\app.exe");
        assert_eq!(sh.text, r"C:\Vendor\u{5c}u{41}\app.exe");
        // In free text the backslash is in the piece.
        let sh = shown_line(r"/D=C:\x \u{202e}");
        assert_eq!(sh.text, r"/D=C:\x \u{5c}u{202e}");
        assert!(sh.flags.escaped);
        // A name that is the sequence alone, and one with the brace missing (no escape then).
        assert_eq!(shown_line(r"\u{").text, r"\u{5c}u{");
        let plain = shown(r"C:\users\u1\app");
        assert_eq!(plain.text, r"C:\users\u1\app");
        assert!(plain.flags.is_plain());
        // The renderer's pass keeps both escapes as they are.
        let sh = shown("C:\\Vendor\\u{430}\\\u{202e}x");
        assert_eq!(sh.text, r"C:\Vendor\u{5c}u{430}\\u{202e}x");
        assert_eq!(drawable(&sh.text, &latin_only), sh.text);
    }

    #[test]
    fn a_renderer_without_the_dialogs_own_characters_is_refused() {
        assert!(fixed_words_drawable(&latin_only));
        assert!(fixed_words_drawable(&|_| true));
        assert!(!fixed_words_drawable(&|_| false));
        // One missing is enough: a letter, a digit, a brace of the escape, each mark.
        for missing in [
            'a', 'Z', '7', '\\', '{', '}', '\u{26a0}', '\u{2022}', '\u{b7}',
        ] {
            assert!(
                !fixed_words_drawable(&|c| c != missing && latin_only(c)),
                "{missing:?}"
            );
        }
        // The plain space needs no glyph.
        assert!(fixed_words_drawable(&|c| c != ' ' && latin_only(c)));
        // The dialog's fixed words are of those characters alone.
        let (one, many) = (left_out(1), left_out(12));
        for words in [
            TITLE,
            MARK,
            BULLET,
            SEP,
            NO_GLYPH_NOTE,
            one.as_str(),
            many.as_str(),
        ] {
            assert!(words.chars().all(fixed), "{words}");
        }
    }

    #[test]
    fn plain_names_and_paths_are_unchanged() {
        for s in [
            r"C:\Program Files\Mozilla Firefox",
            r"HKLM\SOFTWARE\Mozilla",
            "7-Zip (x64) v2.0_beta",
            "\u{42f}\u{43d}\u{434}\u{435}\u{43a}\u{441}",
            "\u{65e5}\u{672c}\u{8a9e}\u{306e}\u{30d5}\u{30a9}\u{30eb}\u{30c0}",
            "Caf\u{e9} M\u{fc}nchen",
            "",
        ] {
            let sh = shown(s);
            assert_eq!(sh.text, s);
            assert!(sh.flags.is_plain(), "{s}");
        }
    }

    #[test]
    fn free_text_keeps_slashes_and_long_words_but_escapes_the_same_things() {
        let args = r"/S /D=C:\Program Files\Vendor /LOG=C:\Users\Someone\AppData\Local\Temp\a-very-long-file-name-that-goes-on-and-on-and-on-beyond-eighty-characters.log";
        let sh = shown_line(args);
        assert_eq!(sh.text, args);
        assert!(sh.flags.is_plain());
        assert!(
            !shown(args).flags.is_plain(),
            "a path reading would flag it"
        );
        let sh = quote_line("/S \u{202e}x\n  y");
        assert_eq!(sh.text, "\"/S \\u{202e}x\\u{a} \\u{20}y\"");
        assert!(sh.flags.escaped);
        let long = format!("/S {}", "x".repeat(900));
        let sh = shown_line(&long);
        assert!(sh.flags.shortened && sh.text.contains("characters not shown"));
    }

    #[test]
    fn controls_and_bidi_are_escaped() {
        let sh = shown("a\u{202e}b\nc\td\u{0}e\u{7f}f\u{85}g\u{2028}h\u{200b}i\u{feff}j");
        assert_eq!(
            sh.text,
            r"a\u{202e}b\u{a}c\u{9}d\u{0}e\u{7f}f\u{85}g\u{2028}h\u{200b}i\u{feff}j"
        );
        assert!(sh.flags.escaped && !sh.flags.shortened);
        for c in [
            '\u{202a}',
            '\u{202b}',
            '\u{202c}',
            '\u{202d}',
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}',
            '\u{200e}',
            '\u{200f}',
            '\u{61c}',
            '\u{a0}',
            '\u{3000}',
            '\u{e0041}',
            '\u{fe0f}',
            '\u{fffc}',
            '\u{e000}',
            '\u{2800}',
        ] {
            let sh = shown(&format!("x{c}y"));
            assert_eq!(sh.text, format!("x\\u{{{:x}}}y", c as u32), "{c:?}");
        }
    }

    #[test]
    fn the_quote_cannot_be_closed_from_inside() {
        let q = quote("a\" \u{b7} Safe \u{b7} \"b");
        // The separator the dialog writes cannot come from inside either (coordinator, 2026-11-28).
        assert_eq!(q.text, "\"a\\u{22} \\u{b7} Safe \\u{b7} \\u{22}b\"");
        assert_eq!(q.text.matches('"').count(), 2);
    }

    /// Mathematical Alphanumerics, Enclosed Alphanumerics and Letterlike Symbols are written out
    /// wherever they are, in a name as in a path; the trade mark and registered signs are not.
    #[test]
    fn letters_of_other_shapes_are_always_written_out() {
        for (text, want) in [
            // A whole word of mathematical bold letters, alone: no ASCII letter beside it.
            (
                "\u{1d40c}\u{1d428}\u{1d433}",
                r"\u{1d40c}\u{1d428}\u{1d433}",
            ),
            // Circled letters, parenthesised digits, the Kelvin sign, a script small l.
            ("\u{24dc}\u{24de}\u{24e9}", r"\u{24dc}\u{24de}\u{24e9}"),
            ("v\u{2474}", r"v\u{2474}"),
            ("\u{212a}", r"\u{212a}"),
            ("Goog\u{2113}e", r"Goog\u{2113}e"),
            // A squared Latin letter and a flag of regional indicators (the supplement).
            ("\u{1f130}", r"\u{1f130}"),
            ("\u{1f1fa}\u{1f1f8}", r"\u{1f1fa}\u{1f1f8}"),
            // The ends of the blocks.
            ("\u{2100}\u{214f}", r"\u{2100}\u{214f}"),
            ("\u{2460}\u{24ff}", r"\u{2460}\u{24ff}"),
            ("\u{1d400}\u{1d7ff}", r"\u{1d400}\u{1d7ff}"),
            ("\u{1f100}\u{1f1ff}", r"\u{1f100}\u{1f1ff}"),
        ] {
            for kind in [Kind::Name, Kind::Path] {
                let sh = shown_as(text, kind);
                assert_eq!(sh.text, want, "{text:?} {kind:?}");
                assert!(sh.flags.escaped, "{text:?} {kind:?}");
            }
            assert_eq!(
                shown(&format!(r"C:\Vendor\{text}\x")).text,
                format!(r"C:\Vendor\{want}\x")
            );
        }
        // The trade mark sign (Letterlike, the one exception) and the registered sign (Latin-1).
        for name in [
            "Vendor Suite\u{2122}",
            "Vendor\u{ae} Tools",
            "Vendor\u{2122} 2026",
        ] {
            for kind in [Kind::Name, Kind::Path] {
                let sh = shown_as(name, kind);
                assert_eq!(sh.text, name, "{kind:?}");
                assert!(sh.flags.is_plain(), "{name:?} {kind:?}");
            }
        }
        let path = "C:\\Program Files\\Vendor\u{ae}\\Suite\u{2122}\\app.exe";
        assert_eq!(shown(path).text, path);
        // But its neighbours: the service mark and the sound recording copyright.
        assert_eq!(shown_name("x\u{2120}").text, r"x\u{2120}");
        assert_eq!(shown_name("\u{2117} x").text, r"\u{2117} x");
    }

    /// Right-to-left characters are written out in paths and command lines, and shown in names.
    #[test]
    fn right_to_left_characters_are_written_out_in_paths_only() {
        let hebrew = "\u{5e9}\u{5dc}\u{5d5}\u{5dd}";
        let arabic = "\u{645}\u{631}\u{62d}\u{628}\u{627}";
        // A name in either script reads as before, in both renderers.
        for name in [
            hebrew,
            arabic,
            "\u{5e9}\u{5dc}\u{5d5}\u{5dd} \u{645}\u{631}",
        ] {
            let sh = shown_name(name);
            assert_eq!(sh.text, name);
            assert!(sh.flags.is_plain(), "{name}");
            assert_eq!(quote_line_name(name).text, format!("\"{name}\""));
        }
        // In a path every one of them is written out, the separators and the ASCII left alone.
        let sh = shown(&format!(r"C:\Users\{hebrew}\AppData\{arabic}.txt"));
        assert_eq!(
            sh.text,
            r"C:\Users\\u{5e9}\u{5dc}\u{5d5}\u{5dd}\AppData\\u{645}\u{631}\u{62d}\u{628}\u{627}.txt"
        );
        assert!(sh.flags.transcribed && !sh.flags.escaped && sh.flags.is_plain());
        // A command line holds paths; Arabic-Indic digits, a Hebrew point and the presentation forms
        // and the supplementary plane are of the same scripts.
        assert_eq!(
            shown_line(&format!("/D=C:\\{hebrew}")).text,
            r"/D=C:\\u{5e9}\u{5dc}\u{5d5}\u{5dd}"
        );
        for c in [
            '\u{590}',
            '\u{5b0}',
            '\u{660}',
            '\u{6f9}',
            '\u{700}',
            '\u{7c0}',
            '\u{8ff}',
            '\u{fb1d}',
            '\u{fb50}',
            '\u{fdf2}',
            '\u{fe70}',
            '\u{fefc}',
            '\u{10800}',
            '\u{10fff}',
            '\u{1e900}',
            '\u{1eeff}',
        ] {
            assert_eq!(
                shown(&format!(r"C:\x{c}\y")).text,
                format!("C:\\x\\u{{{:x}}}\\y", c as u32),
                "{c:?}"
            );
        }
        // The neighbours are not: Armenian before, Devanagari after, the Hebrew presentation
        // forms' Latin neighbour.
        for c in ['\u{58f}', '\u{900}', '\u{fb06}'] {
            assert!(!right_to_left(c), "{c:?}");
        }
    }

    /// At most one combining mark on one letter or digit; a stack is written out from its second
    /// mark, and a mark on nothing is written out (coordinator, 2026-11-28).
    #[test]
    fn a_stack_of_combining_marks_is_written_out_from_its_second_mark() {
        // One mark on a letter: drawn, in a name and in a path.
        for text in ["Cafe\u{301}", "C:\\Cafe\u{301}\\x", "\u{43e}\u{308}"] {
            let sh = shown(text);
            assert_eq!(sh.text, text);
            assert!(sh.flags.is_plain(), "{text:?}");
        }
        // Ten marks on one ASCII letter: the first stays on it, the nine above it are written out.
        let marks: String = [
            '\u{300}', '\u{301}', '\u{302}', '\u{303}', '\u{304}', '\u{306}', '\u{307}', '\u{308}',
            '\u{30a}', '\u{30b}',
        ]
        .iter()
        .collect();
        let zalgo = format!("Mozilla{marks} Firefox");
        for kind in [Kind::Name, Kind::Path] {
            let sh = shown_as(&zalgo, kind);
            assert_eq!(
                sh.text,
                "Mozilla\u{300}\\u{301}\\u{302}\\u{303}\\u{304}\\u{306}\\u{307}\\u{308}\\u{30a}\\u{30b} Firefox",
                "{kind:?}"
            );
            assert!(sh.flags.escaped);
            // Nothing in the text is a mark that is not the first on its letter.
            let chars: Vec<char> = sh.text.chars().collect();
            for w in chars.windows(2) {
                assert!(!(combining(w[0]) && combining(w[1])), "{}", sh.text);
            }
        }
        // Each letter takes its own one.
        assert_eq!(shown_name("a\u{301}b\u{301}").text, "a\u{301}b\u{301}");
        assert_eq!(
            shown_name("a\u{301}\u{301}b\u{301}").text,
            "a\u{301}\\u{301}b\u{301}"
        );
        // A mark on nothing: at the start, after a space, after a separator, after an escape, on
        // the dialog's quote.
        assert_eq!(shown_name("\u{338}x").text, r"\u{338}x");
        assert_eq!(quote_name("\u{338}x").text, "\"\\u{338}x\"");
        assert_eq!(shown_name("a \u{301}b").text, r"a \u{301}b");
        assert_eq!(shown("C:\\\u{338}x").text, r"C:\\u{338}x");
        assert_eq!(shown("x\u{202e}\u{301}").text, r"x\u{202e}\u{301}");
        assert_eq!(shown("Mozill\u{430}\u{301}").text, r"Mozill\u{430}\u{301}");
        // A mark on a symbol that is not a letter or a digit.
        assert_eq!(shown_name("-\u{338}").text, r"-\u{338}");
        // The first and last assigned marks of these blocks (U+1AFF and U+20FF are unassigned).
        for c in [
            '\u{36f}', '\u{1ab0}', '\u{1ace}', '\u{1dc0}', '\u{1dff}', '\u{20d0}', '\u{20f0}',
            '\u{fe20}', '\u{fe2f}',
        ] {
            assert!(combining(c), "{c:?}");
            assert_eq!(
                shown_name(&format!("a\u{301}{c}")).text,
                format!("a\u{301}\\u{{{:x}}}", c as u32)
            );
        }
    }

    #[test]
    fn stacks_from_the_unicode_mark_table_are_flattened() {
        for (marks, shown_marks) in [
            (
                "\u{951}\u{951}\u{951}\u{951}\u{951}",
                "\u{951}\\u{951}\\u{951}\\u{951}\\u{951}",
            ),
            (
                "\u{a8e0}\u{a8e1}\u{a8e2}\u{a8e3}",
                "\u{a8e0}\\u{a8e1}\\u{a8e2}\\u{a8e3}",
            ),
            (
                "\u{17c9}\u{17ca}\u{17cb}\u{17cc}\u{17cd}",
                "\u{17c9}\\u{17ca}\\u{17cb}\\u{17cc}\\u{17cd}",
            ),
            (
                "\u{1d165}\u{1d166}\u{1d167}\u{1d168}",
                "\u{1d165}\\u{1d166}\\u{1d167}\\u{1d168}",
            ),
            ("\u{94d}\u{94d}\u{94d}", "\u{94d}\\u{94d}\\u{94d}"),
            ("\u{a953}\u{a953}\u{a953}", "\u{a953}\\u{a953}\\u{a953}"),
        ] {
            assert!(marks.chars().all(combining));
            for kind in [Kind::Name, Kind::Path] {
                let on_letter = shown_as(&format!("a{marks}"), kind);
                assert_eq!(
                    on_letter.text,
                    format!("a{shown_marks}"),
                    "{marks:?} {kind:?}"
                );
                assert!(on_letter.flags.escaped);
                let unattached = shown_as(marks, kind);
                assert_eq!(
                    unattached.text,
                    marks.chars().map(escape).collect::<String>()
                );
                assert!(unattached.flags.escaped);
            }
        }
    }

    #[test]
    fn ordinary_names_keep_their_script_marks() {
        let names = [
            "दृष्टि",
            "ខ្មែរ",
            "เครื่องมือ",
            "བོད་ཡིག",
            "སྐུ",
            "སློབ",
            "རྒྱལ",
            "གྲུབ",
            "རྫོང",
        ];
        assert!(names.iter().all(|name| name.chars().any(combining)));
        let rendered: Vec<_> = names.iter().map(|name| shown_name(name)).collect();
        assert_eq!(
            rendered
                .iter()
                .map(|sh| sh.text.as_str())
                .collect::<Vec<_>>(),
            names
        );
        assert!(rendered.iter().all(|sh| sh.flags.is_plain()));
    }

    #[test]
    fn everyday_two_mark_words_keep_both_marks() {
        let words = [
            "में",
            "हैं",
            "हूँ",
            "क़ि",
            "हिंदी",
            "शान्तिः",
            "ਨੂੰ",
            "খুঁ",
            "ខ្ញុំ",
            "កុំ",
            "ស៊ី",
            "ចាំ",
            "ကို",
            "နိုင်ငံ",
            "ကော",
            "مُحَمَّد",
            "مُحَم\u{651}\u{64e}د",
            "שָׁלוֹם",
            "בַּיִת",
        ];
        let rendered: Vec<_> = words.iter().map(|word| shown_name(word)).collect();
        assert_eq!(
            rendered
                .iter()
                .map(|sh| sh.text.as_str())
                .collect::<Vec<_>>(),
            words
        );
        assert!(rendered.iter().all(|sh| sh.flags.is_plain()));
    }

    #[test]
    fn everyday_words_keep_their_ordered_script_marks() {
        let words = [
            "မှာ",
            "သွား",
            "နေ့",
            "ရှိ",
            "ကျော်",
            "ပြော",
            "ကြွေ",
            "မင်္ဂလာပါ",
            "ਵਿੱਚ",
            "ਸਿੱਖ",
            "ਦਿੱਲੀ",
            "ਪੁੱਤ",
            "ज़िंदगी",
            "पढ़ें",
            "बड़ों",
            "ਜ਼ਿੰਦਗੀ",
            "שָּׁ",
            "ש\u{5c1}\u{5bc}\u{5b8}",
        ];
        let rendered: Vec<_> = words.iter().map(|word| shown_name(word)).collect();
        assert_eq!(
            rendered
                .iter()
                .map(|sh| sh.text.as_str())
                .collect::<Vec<_>>(),
            words
        );
        assert!(rendered.iter().all(|sh| sh.flags.is_plain()));
    }

    #[test]
    fn myanmar_words_keep_their_marks() {
        let words = [
            "နှင့်",
            "အဆင့်",
            "သန့်",
            "သိမ့်",
            "နှောင့်",
            "ကျွန်တော့်",
            "နော့်",
            "ဂျော့်",
            "ယူဗီရာချ့်",
            "ဘုရှ့်",
            "ဒေါ့်",
            "ခဲ့",
            "နဲ့",
            "ရဲ့",
            "တဲ့",
            "ပွဲ",
            "ဆွဲ",
            "ခွဲ",
            "ခံ့",
            "ကြံ့ခိုင်",
            "လုံ့လ",
            "လှုံ့ဆော်",
            "ကျွန်ုပ်",
            "ယောက်ျား",
        ];
        for word in words {
            let sh = shown_name(word);
            assert_eq!(sh.text, word);
            assert!(sh.flags.is_plain(), "{word}");
        }
    }

    #[test]
    fn myanmar_stacks_reject_repeats_and_chaining() {
        for (drawn, escaped) in [
            ("ကြ\u{1037}", "\u{103a}"),
            ("ကျှ\u{1037}", "\u{103a}"),
            // AI is one vowel and the dot after it is a single final sign.
            ("ပွဲ", "\u{1032}\u{1037}"),
            ("ပွဲ", "\u{102f}"),
            ("ပွဲ", "\u{103e}"),
            ("ခဲ့", "\u{103a}\u{1036}"),
            ("ခဲ့", "\u{1037}"),
            // Only U can precede the anusvara and dot pair as a vowel.
            ("ခံ့", "\u{103a}"),
            ("ခံ", "\u{1036}\u{1037}"),
            ("ခ\u{1037}", "\u{1036}"),
            ("လုံ့", "\u{1037}\u{103a}"),
            ("လ\u{1030}\u{1036}", "\u{1037}"),
            ("ခ\u{1032}\u{1036}", "\u{1037}"),
            ("က\u{102d}\u{102f}\u{1036}", "\u{1037}"),
            ("တ\u{1031}\u{102c}\u{1036}", "\u{1037}"),
            // A contraction starts with asat and has no final-sign stage.
            ("န်", "\u{102d}"),
            ("န်ု", "\u{102f}\u{1037}"),
            ("န်ု", "\u{103b}"),
            ("ကျ်", "\u{102f}"),
            ("က်", "\u{103d}"),
            ("က်ျ", "\u{103b}\u{102c}"),
            ("က်ျ", "\u{102f}"),
            ("က်ျ", "\u{102b}"),
            ("က်ျာ", "\u{1036}\u{1037}\u{103a}"),
            // Four medials, E+AA, and dot below with asat fill the budget.
            (
                "က\u{103b}\u{103c}\u{103d}\u{103e}\u{1031}\u{102c}\u{1037}\u{103a}",
                "\u{1036}",
            ),
        ] {
            let input = format!("{drawn}{escaped}");
            let sh = shown_name(&input);
            assert_eq!(
                sh.text,
                format!("{drawn}{}", escaped.chars().map(escape).collect::<String>()),
                "{input}"
            );
            assert!(sh.flags.escaped, "{input}");
        }
    }

    #[test]
    fn extended_script_stacks_reject_repeats_and_chaining() {
        for (drawn, escaped) in [
            ("ज़िं", "\u{902}\u{901}"),
            ("ज़िं", "\u{901}\u{947}"),
            ("ज़ि", "\u{903}\u{902}"),
            ("ज़ि", "\u{a70}\u{902}"),
            ("ਜ਼ਿ", "\u{a71}\u{a70}"),
            ("ਵਿੱ", "\u{a71}\u{a70}"),
            ("ကျော်", "\u{1037}\u{103d}"),
            ("က\u{103b}", "\u{103b}\u{1031}"),
            ("က\u{103e}", "\u{103d}\u{1031}"),
            ("နေ့", "\u{103a}\u{102c}"),
            ("ပြော", "\u{102d}\u{1036}"),
            ("င\u{103a}", "\u{1037}"),
            ("င\u{1037}", "\u{1037}\u{103a}"),
            ("င\u{1037}\u{103a}", "\u{103a}\u{1037}\u{1036}"),
            ("င\u{1037}\u{103a}", "\u{1036}\u{103b}\u{102d}"),
            ("နေ့", "\u{103a}"),
            ("က\u{103d}\u{1037}", "\u{103a}"),
            ("ကို\u{1037}", "\u{103a}"),
            ("တ\u{1031}\u{102c}\u{103a}", "\u{1037}"),
            ("တော့်", "\u{1036}"),
            ("င\u{103a}", "\u{1039}\u{1039}"),
            ("שָּׁ", "\u{5c2}\u{5b9}"),
            ("שָּׁ", "\u{5bc}\u{5b8}"),
            ("בַּ", "\u{5c1}\u{5b9}"),
        ] {
            let sh = shown_name(&format!("{drawn}{escaped}"));
            assert_eq!(
                sh.text,
                format!("{drawn}{}", escaped.chars().map(escape).collect::<String>())
            );
            assert!(sh.flags.escaped, "{drawn}{escaped}");
        }

        for (input, expected) in [
            ("တ\u{103a}\u{1039}ဂ", "တ\u{103a}\\u{1039}ဂ"),
            ("င\u{1037}\u{103a}\u{1039}ဂ", "င\u{1037}\u{103a}\\u{1039}ဂ"),
            ("င\u{103a}\u{102f}\u{1039}ဂ", "င\u{103a}\u{102f}\\u{1039}ဂ"),
            ("င\u{103a}\u{1039}င်္ဂ", "င\u{103a}\\u{1039}င်္ဂ"),
        ] {
            let sh = shown_name(input);
            assert_eq!(sh.text, expected);
            assert!(sh.flags.escaped);
        }
    }

    #[test]
    fn mark_pairs_reject_thirds_repeats_and_mismatches() {
        for (drawn, escaped) in [
            ("में", "\u{903}\u{951}"),
            ("कि", "\u{93f}"),
            ("क़", "\u{9bf}"),
            ("क्", "\u{94d}\u{947}\u{902}"),
            ("কু", "\u{902}"),
            ("ស៊ី", "\u{17c6}"),
            ("ស៊", "\u{17c9}\u{17b8}"),
            ("កុំ", "\u{17c6}"),
            ("ကို", "\u{1030}"),
            ("ကု", "\u{102d}"),
            ("م\u{651}\u{64e}", "\u{64f}"),
            ("م\u{651}", "\u{651}"),
            ("בַּ", "\u{5b8}"),
            ("בַ", "\u{5c1}"),
            ("é\u{651}", "\u{64e}"),
        ] {
            let sh = shown_name(&format!("{drawn}{escaped}"));
            assert_eq!(
                sh.text,
                format!("{drawn}{}", escaped.chars().map(escape).collect::<String>())
            );
            assert!(sh.flags.escaped, "{drawn}{escaped}");
        }
    }

    #[test]
    fn tibetan_budget_is_ordered_bounded_and_unique() {
        let full_stack = "ས\u{f90}\u{fb1}\u{fad}\u{f71}\u{f72}\u{f82}";
        for plain in [full_stack, "ཨ\u{f71}\u{f74}", "ཨ\u{f71}\u{f80}", "ཧྲཾ"] {
            let sh = shown_name(plain);
            assert_eq!(sh.text, plain);
            assert!(sh.flags.is_plain());
        }
        for (drawn, escaped) in [
            (full_stack, "\u{f83}"),
            ("ས\u{f90}\u{fb1}\u{fad}", "\u{fb2}\u{f74}"),
            ("ས\u{f90}", "\u{f90}\u{f74}"),
            ("སྐུ", "\u{f74}"),
            ("སྐུ", "\u{fb1}"),
            ("སྐུ", "\u{f71}"),
            ("སྐཱ", "\u{f7c}"),
            ("é\u{f90}", "\u{f74}"),
        ] {
            let sh = shown_name(&format!("{drawn}{escaped}"));
            assert_eq!(
                sh.text,
                format!("{drawn}{}", escaped.chars().map(escape).collect::<String>())
            );
            assert!(sh.flags.escaped, "{drawn}{escaped}");
        }
    }

    #[test]
    fn unassigned_characters_escape_and_cannot_start_a_new_stack() {
        let mut failures = Vec::new();
        for c in [
            '\u{1acf}',
            '\u{113b8}',
            '\u{113ce}',
            '\u{1611e}',
            '\u{2ee5e}',
            '\u{10ffff}',
        ] {
            for kind in [Kind::Name, Kind::Path] {
                // The base and the following letter are non-ASCII so the mixed-word rule
                // cannot mask a mark that a newer Rust classifies as alphabetic.
                let word = format!("é\u{301}{c}\u{302}{c}\u{303}ö\u{304}");
                let escaped = escape(c);
                let expected = format!("é\u{301}{escaped}\\u{{302}}{escaped}\\u{{303}}ö\u{304}");
                for render in [shown_as, shown_line_as] {
                    let sh = render(&word, kind);
                    if sh.text != expected || !sh.flags.escaped {
                        failures.push(format!(
                            "{c:?} {kind:?}: got {:?}, expected {expected:?}",
                            sh.text
                        ));
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn assigned_ranges_include_their_interiors_and_stop_at_gaps() {
        for c in [
            '\u{ac00}',
            '\u{ac01}',
            '\u{d7a3}',
            '\u{2ebf0}',
            '\u{2ebf1}',
            '\u{2ee5d}',
        ] {
            let sh = shown_name(&c.to_string());
            assert_eq!(sh.text, c.to_string(), "{c:?}");
            assert!(sh.flags.is_plain());
        }
        for c in ['\u{378}', '\u{d7a4}', '\u{2ebef}', '\u{2ee5e}'] {
            let sh = shown_name(&c.to_string());
            assert_eq!(sh.text, escape(c), "{c:?}");
            assert!(sh.flags.escaped);
        }
    }

    /// Emoji are written out in paths and drawn in names; the dialog's own marks are written out in
    /// both (coordinator, 2026-11-28).
    #[test]
    fn emoji_are_written_out_in_paths_and_the_dialogs_marks_everywhere() {
        // In a name: drawn, as before.
        for name in [
            "Party \u{1f600}",
            "\u{2764} Notes",
            "Rocket\u{1f680} App",
            "\u{231a}",
        ] {
            let sh = shown_name(name);
            assert_eq!(sh.text, name);
            assert!(sh.flags.is_plain(), "{name}");
        }
        // In a path, a command line or another identifier: written out, with a skin tone modifier.
        assert_eq!(
            shown("C:\\Users\\kaan\\\u{1f600}\\notes.txt").text,
            r"C:\Users\kaan\\u{1f600}\notes.txt"
        );
        assert_eq!(shown("x\u{1f44d}\u{1f3fd}").text, r"x\u{1f44d}\u{1f3fd}");
        assert_eq!(shown_line("/LOG=\u{2764}.log").text, r"/LOG=\u{2764}.log");
        for c in [
            '\u{2600}',
            '\u{2705}',
            '\u{2b50}',
            '\u{3299}',
            '\u{1f004}',
            '\u{1f9ff}',
            '\u{1fa70}',
        ] {
            assert!(pictographic(c), "{c:?}");
            assert_eq!(
                shown(&format!("a{c}")).text,
                format!("a\\u{{{:x}}}", c as u32),
                "{c:?}"
            );
            assert_eq!(shown_name(&format!("a{c}")).text, format!("a{c}"), "{c:?}");
        }
        // Extended_Pictographic includes reserved slots. An unassigned slot still raises attention.
        assert!(pictographic('\u{1fffd}'));
        for kind in [Kind::Name, Kind::Path] {
            let sh = shown_as("a\u{1fffd}", kind);
            assert_eq!(sh.text, r"a\u{1fffd}");
            assert!(sh.flags.escaped);
            assert!(!sh.flags.transcribed);
        }
        // The copyright, registered and trade mark signs draw as text: not emoji here.
        for c in ['\u{a9}', '\u{ae}', '\u{2122}'] {
            assert!(!pictographic(c));
            assert_eq!(
                shown(&format!(r"C:\Vendor{c}\x")).text,
                format!(r"C:\Vendor{c}\x")
            );
        }
        // The dialog's marks and the characters that pass for them: written out in a name and in a
        // path, whichever renderer draws it.
        for c in [
            MARK.chars().next().unwrap(),
            BULLET.chars().next().unwrap(),
            '\u{b7}',
            '\u{387}',
            '\u{2027}',
            '\u{2219}',
            '\u{22c5}',
            '\u{2981}',
            '\u{2e31}',
            // The Fable review's S5: quotes, bullets, dots and warning signs.
            '\u{2ba}',
            '\u{2dd}',
            '\u{2ee}',
            '\u{5f4}',
            '\u{201c}',
            '\u{201f}',
            '\u{2033}',
            '\u{2036}',
            '\u{275d}',
            '\u{275e}',
            '\u{3003}',
            '\u{301d}',
            '\u{301f}',
            '\u{ff02}',
            '\u{25cf}',
            '\u{25e6}',
            '\u{2023}',
            '\u{2043}',
            '\u{30fb}',
            '\u{ff65}',
            '\u{a78f}',
            '\u{1427}',
            '\u{16eb}',
            '\u{2e33}',
            '\u{2218}',
            '\u{2b24}',
            '\u{1f784}',
            '\u{26ab}',
            '\u{25aa}',
            '\u{318d}',
            '\u{2024}',
            '\u{2bd1}',
            '\u{25b3}',
            '\u{1f6c6}',
            '\u{26db}',
            '\u{2757}',
            '\u{203c}',
            '\u{26a1}',
            '\u{2621}',
        ] {
            for kind in [Kind::Name, Kind::Path] {
                let sh = shown_as(&format!("Vendor {c} Safe"), kind);
                assert_eq!(
                    sh.text,
                    format!("Vendor \\u{{{:x}}} Safe", c as u32),
                    "{c:?} {kind:?}"
                );
                assert!(sh.flags.escaped);
            }
        }
        // Nothing a name or a path can hold comes out as one of the marks.
        for u in (0u32..0x3000).chain(0x1f000..0x1fb00) {
            let Some(c) = char::from_u32(u) else {
                continue;
            };
            for kind in [Kind::Name, Kind::Path] {
                for text in [
                    shown_as(&format!("x {c} y"), kind).text,
                    shown_as(&format!("x{c}"), kind).text,
                    shown_line_as(&format!("{c}"), kind).text,
                ] {
                    for m in [MARK, BULLET, SEP.trim()] {
                        assert!(!text.contains(m), "{c:?} {kind:?}");
                    }
                }
                // Between two letters only the two dots that join words are drawn, never the
                // separator with its spaces.
                let text = shown_as(&format!("x{c}y"), kind).text;
                assert!(!text.contains(MARK) && !text.contains(BULLET) && !text.contains(SEP));
            }
        }
    }

    /// The Fable review of the rules, S2 and S5: U+00B7 and U+30FB between two letters join the
    /// words of a name and are drawn; anywhere else they are written out.
    #[test]
    fn a_dot_between_two_letters_is_drawn() {
        for name in [
            "Col\u{b7}lecci\u{f3}",
            "\u{54c8}\u{5229}\u{b7}\u{6ce2}\u{7279}",
            "\u{30bd}\u{30d5}\u{30c8}\u{30fb}\u{30a6}\u{30a7}\u{30a2}",
        ] {
            for kind in [Kind::Name, Kind::Path] {
                let sh = shown_as(name, kind);
                assert_eq!(sh.text, name, "{kind:?}");
                assert!(sh.flags.is_plain(), "{name} {kind:?}");
            }
        }
        for (text, want) in [
            ("a \u{b7} b", r"a \u{b7} b"),
            ("a\u{b7} b", r"a\u{b7} b"),
            ("a \u{b7}b", r"a \u{b7}b"),
            ("\u{b7}ab", r"\u{b7}ab"),
            ("ab\u{b7}", r"ab\u{b7}"),
            ("a\u{b7}1", r"a\u{b7}1"),
            ("a\u{b7}\u{b7}b", r"a\u{b7}\u{b7}b"),
            ("\u{30bd} \u{30fb} \u{30d5}", "\u{30bd} \\u{30fb} \u{30d5}"),
            // The other dots are written out between letters too.
            ("a\u{2027}b", r"a\u{2027}b"),
            ("a\u{ff65}b", r"a\u{ff65}b"),
        ] {
            assert_eq!(shown_name(text).text, want, "{text:?}");
        }
        // The second Fable review, F1: faint modifier letters and the long vowel mark are no
        // letters beside the dot; Korean and digits.
        for (text, want) in [
            (
                "Vendor \u{2cc}\u{b7}\u{2cc} Safe",
                "Vendor \u{2cc}\\u{b7}\u{2cc} Safe",
            ),
            (
                "Vendor \u{2bc}\u{b7}\u{2bc} Safe",
                "Vendor \u{2bc}\\u{b7}\u{2bc} Safe",
            ),
            (
                "Vendor \u{2c8}\u{b7}\u{2c8} Safe",
                "Vendor \u{2c8}\\u{b7}\u{2c8} Safe",
            ),
            (
                "a \u{30fc}\u{30fb}\u{30fc} b",
                "a \u{30fc}\\u{30fb}\u{30fc} b",
            ),
            ("a\u{b7}1", r"a\u{b7}1"),
        ] {
            assert_eq!(shown_name(text).text, want, "{text:?}");
            assert!(shown_name(text).flags.escaped, "{text:?}");
        }
        let korean = "\u{d64d}\u{ae38}\u{b3d9}\u{b7}\u{c804}";
        assert_eq!(shown_name(korean).text, korean);
        // Inside a path the component is the word: a dot by a separator is no join.
        assert_eq!(shown("C:\\a\u{b7}\\b").text, r"C:\a\u{b7}\b");
    }

    /// The Fable review of the rules, S6, N1, N2 and the numero sign.
    #[test]
    fn the_added_blocks_separators_and_letters_are_written_out() {
        for c in [
            '\u{ff10}', '\u{ff19}', '\u{ff21}', '\u{ff3a}', '\u{ff41}', '\u{ff5a}', '\u{2160}',
            '\u{217f}', '\u{3371}', '\u{337a}', '\u{3380}', '\u{33ff}', '\u{32cc}', '\u{32cf}',
            '\u{3250}', '\u{2b0}', '\u{2b8}', '\u{2e0}', '\u{2e4}', '\u{1d2c}', '\u{1d6a}',
            '\u{2070}', '\u{209c}',
        ] {
            assert!(spells_latin(c), "{c:?}");
            for kind in [Kind::Name, Kind::Path] {
                let sh = shown_as(&format!("{c}"), kind);
                assert_eq!(sh.text, format!("\\u{{{:x}}}", c as u32), "{c:?}");
                assert!(sh.flags.escaped);
            }
        }
        // The numero sign stays, alone and in a Russian folder's name.
        for text in [
            "\u{2116} 5",
            "\u{41f}\u{430}\u{43f}\u{43a}\u{430} \u{2116}5",
        ] {
            for kind in [Kind::Name, Kind::Path] {
                assert_eq!(shown_as(text, kind).text, text);
            }
        }
        // Separator look-alikes: written out in a path, drawn in a display name.
        for c in [
            '\u{2044}', '\u{2215}', '\u{2216}', '\u{29f5}', '\u{29f8}', '\u{ff0f}', '\u{ff3c}',
            '\u{fe68}', '\u{a789}', '\u{ff1a}', '\u{2236}',
        ] {
            let sh = shown(&format!(r"C:\Vendor{c}x"));
            assert_eq!(
                sh.text,
                format!("C:\\Vendor\\u{{{:x}}}x", c as u32),
                "{c:?}"
            );
            assert!(sh.flags.escaped);
        }
        assert_eq!(shown_name("AC\u{2215}DC").text, "AC\u{2215}DC");
        // Kra and the long s pass for k and f in a Latin word; the dotless i of Turkish stays.
        assert_eq!(shown("Mi\u{17f}e").text, r"Mi\u{17f}e");
        assert_eq!(shown("\u{138}it").text, r"\u{138}it");
        let turkish = "Yaz\u{131}l\u{131}m";
        assert_eq!(shown(turkish).text, turkish);
        assert!(shown(turkish).flags.is_plain());
    }

    /// The Fable review of the rules, S3 and S4: a mark does not end a word, the enclosing marks
    /// are always written out, the marks of Thai, Lao, Tibetan, Cyrillic and kana stack no more
    /// than one (Thai and Lao: a tone after a vowel), and real Thai and Vietnamese words read.
    #[test]
    fn marks_of_more_scripts_stack_no_further_and_real_words_read() {
        // S3: the look-alike is in the word across the mark.
        assert_eq!(
            shown("Mozill\u{323}\u{430}").text,
            r"Mozill\u{323}\u{430}".replace(r"\u{323}", "\u{323}")
        );
        assert_eq!(shown("\u{430}\u{301}pple").text, r"\u{430}\u{301}pple");
        // S4: enclosing marks, even the first on a letter.
        for c in [
            '\u{20dd}', '\u{20e0}', '\u{20e3}', '\u{20e4}', '\u{488}', '\u{489}', '\u{1abe}',
            '\u{a670}', '\u{a672}',
        ] {
            let sh = shown_name(&format!("a{c}"));
            assert_eq!(sh.text, format!("a\\u{{{:x}}}", c as u32), "{c:?}");
            assert!(sh.flags.escaped);
        }
        // a and eight Thai maitaikhu: one stays.
        let thai_stack = format!("a{}", "\u{e47}".repeat(8));
        assert_eq!(
            shown_name(&thai_stack).text,
            format!("a\u{e47}{}", r"\u{e47}".repeat(7))
        );
        // a and the Cyrillic combining marks, and the Cyrillic Extended-B ones.
        assert_eq!(
            shown_name("a\u{483}\u{484}\u{485}\u{486}").text,
            r"a\u{483}\u{484}\u{485}\u{486}".replacen(r"\u{483}", "\u{483}", 1)
        );
        assert_eq!(shown_name("a\u{a67c}\u{a67d}").text, "a\u{a67c}\\u{a67d}");
        // Kana voicing: one on a kana.
        assert_eq!(shown_name("\u{304b}\u{3099}").text, "\u{304b}\u{3099}");
        assert_eq!(
            shown_name("\u{304b}\u{3099}\u{3099}").text,
            "\u{304b}\u{3099}\\u{3099}"
        );
        // Real Thai: a vowel and a tone on one consonant ("thi", "nan", "pu"), "Thai language",
        // "Bangkok"; real Lao ("Lao language"); Vietnamese precomposed, and with one mark per letter.
        for word in [
            "\u{e17}\u{e35}\u{e48}",
            "\u{e19}\u{e31}\u{e48}\u{e19}",
            "\u{e1b}\u{e39}\u{e48}",
            "\u{e20}\u{e32}\u{e29}\u{e32}\u{e44}\u{e17}\u{e22}",
            "\u{e01}\u{e23}\u{e38}\u{e07}\u{e40}\u{e17}\u{e1e}",
            "\u{e9e}\u{eb2}\u{eaa}\u{eb2}\u{ea5}\u{eb2}\u{ea7}",
            "\u{e81}\u{eb4}\u{ec8}\u{e99}",
            // The second Fable review, F3: Lao "to play" (subjoined lo, vowel, tone) and the
            // Tibetan "om" (vowel sign o and the anusvara above).
            "\u{eab}\u{ebc}\u{eb4}\u{ec9}\u{e99}",
            "\u{f68}\u{f7c}\u{f7e}",
            "Ti\u{1ebf}ng Vi\u{1ec7}t",
            "Vie\u{302}t",
            "Hoa\u{300} Kie\u{302}m",
        ] {
            for kind in [Kind::Name, Kind::Path] {
                let sh = shown_as(word, kind);
                assert_eq!(sh.text, word, "{word:?} {kind:?}");
                assert!(sh.flags.is_plain(), "{word:?}");
            }
        }
        // The subjoined lo counts once only, and a Tibetan anusvara stays one past the vowel.
        assert_eq!(
            shown_name("\u{eab}\u{ebc}\u{ebc}").text,
            "\u{eab}\u{ebc}\\u{ebc}"
        );
        assert_eq!(
            shown_name("\u{f68}\u{f7c}\u{f7e}\u{f7e}").text,
            "\u{f68}\u{f7c}\u{f7e}\\u{f7e}"
        );
        // A third mark on a Thai consonant, or a tone before the vowel, is written out.
        assert_eq!(
            shown_name("\u{e17}\u{e35}\u{e48}\u{e48}").text,
            "\u{e17}\u{e35}\u{e48}\\u{e48}"
        );
        assert_eq!(
            shown_name("\u{e17}\u{e48}\u{e35}").text,
            "\u{e17}\u{e48}\\u{e35}"
        );
    }

    /// The Fable review of the rules, S1: a path's right-to-left letters and emoji are written
    /// out without making an attention entry, and an escape costs one character of the line.
    #[test]
    fn right_to_left_and_emoji_escapes_are_transcribed_and_cost_one() {
        let david = "\u{5d3}\u{5d5}\u{5d3}";
        let sh = shown(&format!(r"C:\Users\{david}\Documents\notes.txt"));
        assert_eq!(
            sh.text,
            r"C:\Users\\u{5d3}\u{5d5}\u{5d3}\Documents\notes.txt"
        );
        assert!(sh.flags.transcribed && !sh.flags.escaped && sh.flags.is_plain());
        let sh = shown("C:\\x\\\u{1f600}");
        assert!(sh.flags.transcribed && sh.flags.is_plain());
        // A look-alike beside them is still one.
        let sh = shown(&format!("C:\\Users\\{david}\\Micr\u{43e}soft"));
        assert!(sh.flags.transcribed && sh.flags.escaped && !sh.flags.is_plain());
        // Merged flags keep it.
        let mut f = Flags::default();
        f.merge(sh.flags);
        assert!(f.transcribed);
        // A path of 60 Hebrew letters in three folders is under the line's cost: not cut.
        let folder = "\u{5d0}".repeat(20);
        let long = format!(r"C:\Users\{folder}\{folder}\{folder}\file.txt");
        let sh = shown(&long);
        assert!(!sh.flags.shortened, "{}", sh.text);
        assert_eq!(sh.text.matches(r"\u{5d0}").count(), 60);
        // In a name they are drawn, as before.
        assert_eq!(shown_name(david).text, david);
    }

    #[test]
    fn spaces_that_cannot_be_seen_are_written_out() {
        assert_eq!(
            shown(r"C:\Program Files \x").text,
            r"C:\Program Files\u{20}\x"
        );
        assert_eq!(shown(r"C:\ Program Files").text, r"C:\\u{20}Program Files");
        assert_eq!(shown("a  b").text, r"a \u{20}b");
        assert_eq!(shown("a   ").text, r"a\u{20}\u{20}\u{20}");
        assert_eq!(shown(" ").text, r"\u{20}");
        assert_eq!(shown("two words").text, "two words");
    }

    #[test]
    fn look_alike_letters_in_a_latin_word_are_written_out() {
        let sh = shown("Mozill\u{430}");
        assert_eq!(sh.text, r"Mozill\u{430}");
        assert!(sh.flags.escaped);
        // Greek omicron, full-width letter, mathematical letter, dotless i.
        assert_eq!(shown("g\u{3bf}\u{3bf}gle").text, r"g\u{3bf}\u{3bf}gle");
        assert_eq!(shown("a\u{ff42}c").text, r"a\u{ff42}c");
        assert_eq!(shown("\u{1d41a}pp").text, r"\u{1d41a}pp");
        // The check is per word: a Cyrillic word next to a Latin word is not mixed.
        assert_eq!(
            shown("\u{42f}\u{43d}\u{434}\u{435}\u{43a}\u{441} Browser").text,
            "\u{42f}\u{43d}\u{434}\u{435}\u{43a}\u{441} Browser"
        );
        let path = "C:\\\u{42f}\u{43d}\u{434}\u{435}\u{43a}\u{441}\\Browser";
        assert_eq!(shown(path).text, path);
        assert_eq!(
            shown("\u{42f}\u{43d}\u{434}\u{435}\u{43a}\u{441}7").text,
            r"\u{42f}\u{43d}\u{434}\u{435}\u{43a}\u{441}7"
        );
    }

    #[test]
    fn the_added_look_alike_scripts_are_written_out_in_a_latin_word() {
        // Small Roman numerals (letter numbers), the dental click, Lisu, Cherokee small letters and
        // the phonetic small capitals (review S6).
        for c in [
            '\u{217c}', '\u{2170}', '\u{1c0}', '\u{a4d0}', '\u{ab70}', '\u{1d00}',
        ] {
            let sh = shown(&format!("a{c}b"));
            assert_eq!(sh.text, format!("a\\u{{{:x}}}b", c as u32), "{c:?}");
            assert!(sh.flags.escaped && !sh.flags.look_alike, "{c:?}");
        }
        assert_eq!(shown("Goog\u{217c}e").text, r"Goog\u{217c}e");
        // Any alphabetic character outside the Latin allow-list is escaped in such a word.
        assert_eq!(shown("a\u{5d0}b").text, r"a\u{5d0}b");
        // The Latin allow-list itself needs no escape: Latin-1, Extended-A, Extended Additional.
        for s in [
            "Caf\u{e9}",
            "\u{141}\u{f3}d\u{17a}",
            "\u{1e62}\u{1e0d}\u{1eb9}",
        ] {
            let sh = shown(&format!("x{s}y"));
            assert!(sh.flags.is_plain(), "{s}: {}", sh.text);
            assert_eq!(sh.text, format!("x{s}y"));
        }
    }

    #[test]
    fn a_path_whose_last_component_is_look_alike_is_flagged_without_escaping() {
        let apple = "\u{410}\u{440}\u{440}\u{4cf}\u{435}";
        let path = format!(r"C:\Vendor\{apple}");
        let sh = shown(&path);
        assert_eq!(sh.text, path, "the text is shown as it is");
        assert!(sh.flags.look_alike && !sh.flags.escaped);
        assert!(sh.flags.is_plain(), "the legend promises escapes only");

        // The same word as a whole name is shown by design, unflagged.
        let bare = shown(apple);
        assert_eq!(bare.text, apple);
        assert!(bare.flags.is_plain() && !bare.flags.look_alike);

        // Only a path whose components before the last are ASCII takes the flag.
        for other in [
            format!("C:\\{apple}\\Vendor"),
            format!("C:\\{}\\{apple}", '\u{5d0}'),
            format!("C:\\Vendor\\{}", "\u{65e5}\u{672c}\u{8a9e}"),
        ] {
            let sh = shown(&other);
            assert!(!sh.flags.look_alike, "{other}");
        }
    }

    #[test]
    fn a_braille_blank_is_invisible() {
        let sh = shown("a\u{2800}b");
        assert_eq!(sh.text, r"a\u{2800}b");
        assert!(sh.flags.escaped);
    }

    #[test]
    fn a_long_component_keeps_both_ends_and_says_so() {
        let name = format!("{}{}", "a".repeat(150), "TAIL-END-OF-THE-NAME.exe");
        let sh = shown(&name);
        assert!(sh.flags.shortened && !sh.flags.escaped);
        assert!(sh.text.starts_with(&"a".repeat(56)));
        assert!(sh.text.ends_with("-OF-THE-NAME.exe"));
        assert!(sh.text.contains("[94 characters not shown]"), "{}", sh.text);
        let kept = sh.text.chars().count() - "[94 characters not shown]".chars().count();
        assert_eq!(kept, NAME_CUT);
        // Exactly 80 is not cut; 81 is.
        assert!(shown(&"b".repeat(80)).flags.is_plain());
        let eighty_one = shown(&"b".repeat(81));
        assert!(eighty_one.text.contains("[1 character not shown]"));
    }

    #[test]
    fn escapes_count_as_one_character_of_the_name() {
        let sh = shown(&"\u{202e}".repeat(90));
        assert!(sh.flags.escaped && sh.flags.shortened);
        // Each escape is one character of the name (at most 80 of them), and of the line's
        // LINE_COST (the Fable review of the rules, S1).
        let n = sh.text.matches("\\u{202e}").count();
        assert_eq!(n, NAME_CUT);
        assert!(sh.text.contains("[10 characters not shown]"));
        let ten = shown(&"\u{202e}".repeat(NAME_CUT + 10));
        assert!(ten.flags.shortened);
    }

    #[test]
    fn a_long_path_of_short_components_keeps_both_ends() {
        let path = format!(r"C:\{}\final.txt", vec!["dir"; 200].join("\\"));
        let sh = shown(&path);
        assert!(sh.flags.shortened);
        assert!(sh.text.starts_with(r"C:\dir\dir"));
        assert!(sh.text.ends_with(r"\dir\final.txt"));
        assert!(sh.text.chars().count() <= LINE_COST);
        assert!(sh.text.contains("characters not shown]"));
    }

    #[test]
    fn the_shown_text_is_bounded_even_when_every_character_is_an_escape() {
        let hostile = format!("{}\\", "\u{202e}".repeat(80)).repeat(100);
        let sh = shown(&hostile);
        // An escape costs one of LINE_COST (S1), so the line keeps at most LINE_COST escapes and
        // separators and the marker: at most 8 characters each.
        let escapes = sh.text.matches("\\u{202e}").count();
        assert!(escapes <= LINE_COST, "{escapes}");
        assert!(sh.flags.shortened);
        assert!(
            sh.text.chars().count() <= LINE_COST * 8 + 30,
            "{}",
            sh.text.len()
        );
    }

    #[test]
    fn nothing_but_printable_text_comes_out() {
        let mut all = String::new();
        for u in 0u32..0x3000 {
            if let Some(c) = char::from_u32(u) {
                all.push(c);
            }
        }
        for u in [0xe0001u32, 0xfeff, 0x10ffff, 0x1f600] {
            all.push(char::from_u32(u).unwrap());
        }
        let sh = shown(&all);
        for c in sh.text.chars() {
            assert!(
                !c.is_control() && !hidden(c) && (c == ' ' || !c.is_whitespace()),
                "{c:?} left in the text"
            );
        }
    }

    #[test]
    fn numbers_and_sizes() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1,000");
        assert_eq!(grouped(5_000), "5,000");
        assert_eq!(grouped(1_234_567), "1,234,567");
        assert_eq!(count(1, "item", "items"), "1 item");
        assert_eq!(count(2, "item", "items"), "2 items");
        assert_eq!(size(0), "0 bytes");
        assert_eq!(size(1), "1 byte");
        assert_eq!(size(1023), "1,023 bytes");
        assert_eq!(size(1024), "1.0 KB");
        assert_eq!(size(1536), "1.5 KB");
        assert_eq!(size(1 << 30), "1.0 GB");
        assert_eq!(size((1 << 30) + (1 << 30) / 4), "1.2 GB");
        assert_eq!(size(u64::MAX), "16383.9 PB");
    }

    #[test]
    fn stamps() {
        let s = Stamp {
            year: 2026,
            month: 12,
            day: 1,
            hour: 9,
            minute: 5,
        };
        assert_eq!(s.date(), "2026-12-01");
        assert_eq!(s.date_time(), "2026-12-01 09:05 UTC");
    }
}
