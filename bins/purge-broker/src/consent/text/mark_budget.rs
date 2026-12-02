//! The script-specific exceptions to the one-mark consent budget.

const LAO_LO: char = '\u{ebc}';
const TIBETAN_A_CHUNG: char = '\u{f71}';

enum BrahmicMark {
    Vowel,
    NasalOrVisarga,
    Nukta,
}

/// Dependent vowels, bindus and visarga, and nukta in the Indic blocks with these pairs.
/// The vowel ranges exclude viramas and independent spacing signs such as Tamil aytham.
fn brahmic_mark(c: u32) -> Option<BrahmicMark> {
    use BrahmicMark::*;
    Some(match c {
        0x093A..=0x093B
        | 0x093E..=0x094C
        | 0x094E..=0x094F
        | 0x0955..=0x0957
        | 0x0962..=0x0963
        | 0x09BE..=0x09C4
        | 0x09C7..=0x09C8
        | 0x09CB..=0x09CC
        | 0x09E2..=0x09E3
        | 0x0A3E..=0x0A42
        | 0x0A47..=0x0A48
        | 0x0A4B..=0x0A4C
        | 0x0ABE..=0x0AC5
        | 0x0AC7..=0x0AC9
        | 0x0ACB..=0x0ACC
        | 0x0AE2..=0x0AE3
        | 0x0B3E..=0x0B44
        | 0x0B47..=0x0B48
        | 0x0B4B..=0x0B4C
        | 0x0B62..=0x0B63
        | 0x0BBE..=0x0BC2
        | 0x0BC6..=0x0BC8
        | 0x0BCA..=0x0BCC
        | 0x0C3E..=0x0C44
        | 0x0C46..=0x0C48
        | 0x0C4A..=0x0C4C
        | 0x0C62..=0x0C63
        | 0x0CBE..=0x0CC4
        | 0x0CC6..=0x0CC8
        | 0x0CCA..=0x0CCC
        | 0x0CE2..=0x0CE3
        | 0x0D3E..=0x0D44
        | 0x0D46..=0x0D48
        | 0x0D4A..=0x0D4C
        | 0x0D57
        | 0x0D62..=0x0D63
        | 0x0DCF..=0x0DD4
        | 0x0DD6
        | 0x0DD8..=0x0DDF
        | 0x0DF2..=0x0DF3 => Vowel,
        0x0900..=0x0903
        | 0x0981..=0x0983
        | 0x0A01..=0x0A03
        | 0x0A70
        | 0x0A81..=0x0A83
        | 0x0B01..=0x0B03
        | 0x0B82
        | 0x0C00..=0x0C04
        | 0x0C81..=0x0C83
        | 0x0D00..=0x0D03
        | 0x0D81..=0x0D83 => NasalOrVisarga,
        0x093C | 0x09BC | 0x0A3C | 0x0ABC | 0x0B3C | 0x0C3C | 0x0CBC => Nukta,
        _ => return None,
    })
}

/// Some operands of a permitted pair are Mc with combining class zero. Count them as marks
/// too, so a spacing vowel cannot reset the budget and a spacing visarga cannot bypass it.
pub(super) fn pair_mark(c: char) -> bool {
    let c = c as u32;
    matches!(c, 0x102B..=0x1031 | 0x17B6..=0x17C6) || brahmic_mark(c).is_some()
}

fn second_mark(base: char, first: char, second: char) -> bool {
    let (first, second) = (first as u32, second as u32);
    let (low, high) = (first.min(second), first.max(second));
    match base as u32 {
        // Some spellings put the points in canonical combining-class order.
        0x05D0..=0x05EA => {
            let vowel = |c| matches!(c, 0x05B0..=0x05BB | 0x05C7);
            let point = |c| c == 0x05BC || base == '\u{5e9}' && matches!(c, 0x05C1 | 0x05C2);
            (vowel(first) && point(second)) || (point(first) && vowel(second))
        }
        0x0600..=0x06FF | 0x0750..=0x077F | 0x0870..=0x08C8 => {
            base.is_alphabetic() && matches!(low, 0x064B..=0x0650) && high == 0x0651
        }
        0x0E01..=0x0E2E => {
            matches!(first, 0x0E31 | 0x0E34..=0x0E3A | 0x0E47) && matches!(second, 0x0E48..=0x0E4E)
        }
        0x0E81..=0x0EAE => {
            matches!(first, 0x0EB1 | 0x0EB4..=0x0EBB) && matches!(second, 0x0EC8..=0x0ECD)
        }
        0x1000..=0x1021 | 0x103F => matches!(
            (first, second),
            (0x102D, 0x102F) | (0x1031, 0x102B..=0x102C)
        ),
        0x1780..=0x17A2 => matches!(
            (first, second),
            (0x17C9 | 0x17CA, 0x17B6..=0x17C5) | (0x17B6 | 0x17BB, 0x17C6)
        ),
        b => {
            // Each of these ten Indic blocks has 128 code points. Select only consonant
            // bases within the marks' own block.
            matches!(
                b,
                0x0915..=0x0939 | 0x0958..=0x095F | 0x0978..=0x097F
                | 0x0995..=0x09B9 | 0x09DC..=0x09DF | 0x09F0..=0x09F1
                | 0x0A15..=0x0A39 | 0x0A59..=0x0A5E
                | 0x0A95..=0x0AB9 | 0x0AF9
                | 0x0B15..=0x0B39 | 0x0B5C..=0x0B5F | 0x0B71
                | 0x0B95..=0x0BB9
                | 0x0C15..=0x0C39 | 0x0C58..=0x0C5A
                | 0x0C95..=0x0CB9 | 0x0CDE
                | 0x0D15..=0x0D3A
                | 0x0D9A..=0x0DC6
            ) && b / 0x80 == first / 0x80
                && b / 0x80 == second / 0x80
                && matches!(
                    (brahmic_mark(first), brahmic_mark(second)),
                    (Some(BrahmicMark::Vowel), Some(BrahmicMark::NasalOrVisarga))
                        | (Some(BrahmicMark::Nukta), Some(BrahmicMark::Vowel))
                )
        }
    }
}

fn tibetan_subjoined(c: char) -> bool {
    matches!(c as u32, 0x0F8D..=0x0F97 | 0x0F99..=0x0FBC)
}

fn tibetan_vowel(c: char) -> bool {
    matches!(c as u32, 0x0F72..=0x0F7D | 0x0F80..=0x0F81)
}

/// Subjoined signs and consonants precede the vowel, which precedes one nasal sign.
/// A-chung is a vowel on its own or the first element of long i, u, and reversed i.
fn tibetan_extension(marks: &[char], c: char) -> bool {
    let subjoined = marks.iter().take_while(|&&m| tibetan_subjoined(m)).count();
    let nasal = matches!(c as u32, 0x0F7E | 0x0F82 | 0x0F83);
    match &marks[subjoined..] {
        [] => {
            (subjoined < 3 && tibetan_subjoined(c))
                || tibetan_vowel(c)
                || c == TIBETAN_A_CHUNG
                || nasal
        }
        [TIBETAN_A_CHUNG] => matches!(c as u32, 0x0F72 | 0x0F74 | 0x0F80) || nasal,
        [vowel] | [TIBETAN_A_CHUNG, vowel] => tibetan_vowel(*vowel) && nasal,
        _ => false,
    }
}

/// Extending a contiguous stack on a drawn base. Lao subjoined lo is part of the consonant
/// once, before the vowel and tone. Every other exception is capped at two marks or uses the
/// Tibetan order and budget above.
pub(super) fn draws(base: char, marks: &[char], c: char) -> bool {
    if c == LAO_LO {
        return marks.is_empty() && matches!(base as u32, 0x0E81..=0x0EAE);
    }
    if marks.contains(&c) {
        return false;
    }
    match marks.strip_prefix(&[LAO_LO]).unwrap_or(marks) {
        [] => true,
        marks if matches!(base as u32, 0x0F40..=0x0F6C | 0x0F88..=0x0F8C) => {
            tibetan_extension(marks, c)
        }
        [first] => second_mark(base, *first, c),
        _ => false,
    }
}
