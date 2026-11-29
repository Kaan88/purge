//! Fuzz-style: no template the lint accepts can expand to a location the deny list refuses
//! (docs/M4_PLAN.md §4.2 package 3, invariant I2), over the deny rules of `kb/deny.json` and the
//! guard's built-in rules.
//!
//! Templates are generated near the deny rules: each data rule of `kb/deny.json` is turned into
//! templates (its path under the matching place token, then cut short, extended, with a segment
//! replaced by a wildcard or a placeholder), and random templates are drawn from a vocabulary of every
//! literal segment of every compiled rule. Each accepted template is then expanded with every
//! vocabulary word its wildcard matches, every vocabulary word of a placeholder's shape and random
//! values, in every combination, and each expansion is given to the guard. A deterministic generator
//! keeps failures reproducible.

use std::collections::BTreeSet;

use purge_guard::canon::{GuardEnv, canon_key, canon_path};
use purge_guard::containers;
use purge_guard::deny::{DataRuleKind, DenyList, Exemptions, kb_rules};
use purge_kb::template::Part;
use purge_kb::{Placeholder, Template, Values, lint_json};
use purge_model::{PlaceKind, PlaceToken, Target};
use serde_json::json;

/// xorshift64*: deterministic, no crate.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn pack_with(at: &str) -> String {
    json!({
        "id": "fuzz",
        "version": 1,
        "title": "Fuzz",
        "match": [{ "program": "Fuzz", "arp_name": "Fuzz*" }],
        "leftovers": [{ "at": at }],
        "parent_if_empty": [at],
        "max_weight": 4
    })
    .to_string()
}

/// Every literal segment of the compiled rules and value containers, with globbed ones opened up.
fn vocabulary(deny: &DenyList) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut add = |s: String| {
        if !s.is_empty() && !s.contains([':', '%', '?']) && seen.insert(s.to_lowercase()) {
            out.push(s);
        }
    };
    let patterns = deny
        .rules()
        .iter()
        .map(|r| r.pattern().to_owned())
        .chain(containers::all_value_containers().map(str::to_owned));
    for pattern in patterns {
        for seg in pattern.split('\\') {
            if seg.contains('*') {
                add(seg.replace('*', ""));
                add(seg.replace('*', "q"));
            } else {
                add(seg.to_owned());
            }
        }
    }
    for extra in [
        "Sample", "Vendor", "App", "x", "Firefox", "Mozilla", "Code", "Cache", "updates",
    ] {
        add(extra.to_owned());
    }
    for p in Placeholder::ALL {
        add(p.sample().to_owned());
    }
    out
}

/// Whether the guard refuses `location` (a path through `root_rejection`, a key through the deny
/// list and the value containers), as the lint's own check would put it.
fn refused(deny: &DenyList, base: PlaceToken, location: &str) -> Option<String> {
    let env = deny.env();
    let sid = Some(GuardEnv::SAMPLE_SID);
    match base.kind() {
        PlaceKind::Dir => {
            // A location that does not canonicalise cannot be a target at all; the guard refuses it
            // later the same way, so only a canonical one can show a lint gap.
            let canon = canon_path(location, env, sid).ok()?;
            if canon.needs_long_name {
                return None;
            }
            deny.root_rejection(&canon.path, true)
        }
        PlaceKind::Key => {
            let key = canon_key(location, None, env, sid).ok()?.key_path();
            let target = Target::RegKey { path: key.clone() };
            let ex = Exemptions {
                long_names_resolved: true,
                ..Exemptions::default()
            };
            deny.denying_rule(&target, &ex)
                .or_else(|| containers::check(&target, env).map(|_| format!("container {key}")))
        }
        PlaceKind::Redaction => Some("redaction".into()),
    }
}

/// Every expansion of a template over the vocabulary and a few random values.
fn expansions(template: &Template, vocab: &[String], rng: &mut Rng) -> Vec<String> {
    let mut per_segment: Vec<Vec<String>> = Vec::new();
    for segment in template.segments() {
        if let Some(lit) = segment.literal() {
            per_segment.push(vec![lit.to_owned()]);
            continue;
        }
        let mut options = BTreeSet::new();
        // Placeholders take vocabulary words of their shape and random values of it.
        let placeholders: Vec<Placeholder> = segment
            .parts()
            .iter()
            .filter_map(|p| match p {
                Part::Ph(p) => Some(*p),
                _ => None,
            })
            .collect();
        let mut value_sets = vec![Values::samples()];
        for p in &placeholders {
            let mut words: Vec<String> = vocab
                .iter()
                .filter(|w| p.accepts(w) || p.accepts(&w.to_uppercase()))
                .cloned()
                .collect();
            words.push(random_value(*p, rng));
            let mut next = Vec::new();
            for values in &value_sets {
                for w in &words {
                    let mut v = values.clone();
                    let w = if p.accepts(w) {
                        w.clone()
                    } else {
                        w.to_uppercase()
                    };
                    v.set(*p, &w).unwrap();
                    next.push(v);
                }
            }
            value_sets = next;
        }
        for values in &value_sets {
            if segment.is_wildcard() {
                let random = random_word(rng);
                for word in vocab.iter().chain([&random]) {
                    if segment.matches(word, values) {
                        options.insert(word.clone());
                    }
                }
                // The wildcard's own text with a random filling.
                let filled: String = segment
                    .parts()
                    .iter()
                    .map(|p| match p {
                        Part::Lit(t) => t.clone(),
                        Part::Ph(_) => String::new(),
                        Part::Star => random_word(rng),
                    })
                    .collect();
                if segment.matches(&filled, values) {
                    options.insert(filled);
                }
            } else {
                let one = Template::parse(&format!(r"%APPDATA%\{segment}"))
                    .unwrap()
                    .expand(values, None)
                    .unwrap();
                options.insert(one.rsplit('\\').next().unwrap().to_owned());
            }
        }
        per_segment.push(options.into_iter().collect());
    }
    let mut out = vec![template.base().text().into_owned()];
    for options in &per_segment {
        out = out
            .iter()
            .flat_map(|prefix| options.iter().map(move |o| format!(r"{prefix}\{o}")))
            .collect();
        // The vocabulary grows with the guard's value containers; every combination is still checked.
        // The largest now is two `{guid}` segments and a `*` (about 370,000).
        assert!(out.len() < 1_000_000, "expansion blew up for {template}");
    }
    out
}

fn random_word(rng: &mut Rng) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 -_.";
    let len = 1 + rng.below(10);
    let mut s: String = (0..len).map(|_| *rng.pick(CHARS) as char).collect();
    while s.ends_with(['.', ' ']) {
        s.pop();
    }
    if s.is_empty() { "w".into() } else { s }
}

fn random_value(p: Placeholder, rng: &mut Rng) -> String {
    let hex = |rng: &mut Rng, n: usize| -> String {
        (0..n)
            .map(|_| *rng.pick(b"0123456789ABCDEF") as char)
            .collect()
    };
    match p {
        Placeholder::Guid => format!(
            "{{{}-{}-{}-{}-{}}}",
            hex(rng, 8),
            hex(rng, 4),
            hex(rng, 4),
            hex(rng, 4),
            hex(rng, 12)
        ),
        Placeholder::Sid => format!("S-1-5-21-{}-{}", rng.below(1 << 30), rng.below(5000)),
        Placeholder::Ver => format!("{}.{}", rng.below(100), rng.below(1000)),
        Placeholder::InstallHash => hex(rng, 16),
    }
}

/// The place token and rest a deny-rule pattern lies under, if any token covers it.
fn templates_of_pattern(kind: DataRuleKind, pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    match kind {
        DataRuleKind::Path => {
            let Some((token, rest)) = pattern.split_once('\\') else {
                return out;
            };
            let base = match token.to_ascii_uppercase().as_str() {
                "%PROGRAMFILES%" => PlaceToken::ProgramFiles,
                "%PROGRAMDATA%" => PlaceToken::ProgramData,
                "%APPDATA%" => PlaceToken::AppData,
                "%LOCALAPPDATA%" => PlaceToken::LocalAppData,
                "%USERPROFILE%" => PlaceToken::UserProfile,
                _ => return out,
            };
            out.push(format!(r"{base}\{rest}"));
        }
        DataRuleKind::Key => {
            let upper = pattern.to_ascii_uppercase();
            let rest = |prefix: &str| pattern[prefix.len()..].trim_start_matches('\\').to_owned();
            if upper.starts_with(r"HKLM\SOFTWARE\CLASSES") {
                let r = rest(r"HKLM\SOFTWARE\Classes");
                out.push(format!(r"HKLM\SOFTWARE\Classes\{r}"));
                out.push(format!(r"HKCU\Software\Classes\{r}"));
            } else if upper.starts_with(r"HKLM\SOFTWARE") {
                let r = rest(r"HKLM\SOFTWARE");
                out.push(format!(r"HKLM\SOFTWARE\{r}"));
                out.push(format!(r"HKLM\SOFTWARE\WOW6432Node\{r}"));
            } else if upper.starts_with(r"*\SOFTWARE") {
                let r = rest(r"*\SOFTWARE");
                out.push(format!(r"HKLM\SOFTWARE\{r}"));
                out.push(format!(r"HKCU\Software\{r}"));
            } else if upper.starts_with(r"HKCR") {
                let r = rest("HKCR");
                out.push(format!(r"HKLM\SOFTWARE\Classes\{r}"));
                out.push(format!(r"HKCU\Software\Classes\{r}"));
            }
        }
    }
    out
}

/// Variations of a template: cut short, extended, and each segment from the second on replaced by a
/// wildcard, a globbed form of itself or a placeholder.
fn variations(text: &str, rng: &mut Rng) -> Vec<String> {
    let Some((base, rest)) = PlaceToken::split_prefix(text) else {
        return Vec::new();
    };
    let segs: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
    let join = |segs: &[String]| {
        let mut out = base.text().into_owned();
        for s in segs {
            out.push('\\');
            out.push_str(s);
        }
        out
    };
    let owned: Vec<String> = segs.iter().map(|s| (*s).to_owned()).collect();
    let mut out = vec![join(&owned)];
    for cut in 1..owned.len() {
        out.push(join(&owned[..cut]));
    }
    let mut longer = owned.clone();
    longer.push(random_word(rng));
    out.push(join(&longer));
    for i in 1..owned.len() {
        let seg = &owned[i];
        let mut forms = vec!["*".to_owned(), format!("{}*", first_chars(seg, 2))];
        if seg.chars().count() > 3 {
            forms.push(format!("*{}", last_chars(seg, 2)));
        }
        for p in Placeholder::ALL {
            forms.push(format!("{{{}}}", p.name()));
        }
        for form in forms {
            let mut v = owned.clone();
            v[i] = form;
            out.push(join(&v));
        }
    }
    out
}

fn first_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn last_chars(s: &str, n: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    chars[chars.len().saturating_sub(n)..].iter().collect()
}

fn check(deny: &DenyList, vocab: &[String], text: &str, rng: &mut Rng, accepted: &mut usize) {
    if lint_json(&pack_with(text), deny).is_err() {
        return;
    }
    *accepted += 1;
    let template = Template::parse(text).expect("an accepted template parses");
    for location in expansions(&template, vocab, rng) {
        if let Some(rule) = refused(deny, template.base(), &location) {
            panic!("lint accepted {text}, but its expansion {location} is refused by {rule}");
        }
    }
}

#[test]
fn templates_near_the_data_rules_never_expand_into_them() {
    let deny = DenyList::compile(&GuardEnv::sample());
    assert!(deny.invalid().is_none());
    let vocab = vocabulary(&deny);
    let mut rng = Rng(0x5EED_0001);
    let mut accepted = 0;
    let mut tried = 0;
    let rules = kb_rules().expect("kb/deny.json");
    assert!(!rules.is_empty());
    for rule in &rules {
        for base in templates_of_pattern(rule.kind, &rule.pattern) {
            for text in variations(&base, &mut rng) {
                tried += 1;
                check(&deny, &vocab, &text, &mut rng, &mut accepted);
            }
        }
    }
    assert!(tried > 200, "tried {tried}");
    assert!(
        accepted > 20,
        "only {accepted} of {tried} accepted: the test checks too little"
    );
}

#[test]
fn random_templates_never_expand_into_a_deny_rule() {
    let deny = DenyList::compile(&GuardEnv::sample());
    let vocab = vocabulary(&deny);
    let bases: Vec<PlaceToken> = PlaceToken::FIXED
        .into_iter()
        .filter(|t| t.in_packs())
        .collect();
    let mut rng = Rng(0x5EED_0002);
    let mut accepted = 0;
    for _ in 0..3000 {
        let base = *rng.pick(&bases);
        let depth = 1 + rng.below(4);
        let mut text = base.text().into_owned();
        let wild_at = if rng.below(2) == 0 {
            Some(1 + rng.below(depth))
        } else {
            None
        };
        for d in 1..=depth {
            let seg = match rng.below(8) {
                _ if Some(d) == wild_at => match rng.below(3) {
                    0 => "*".to_owned(),
                    1 => format!("{}*", first_chars(rng.pick(&vocab), 2)),
                    _ => format!("*{}", last_chars(rng.pick(&vocab), 2)),
                },
                0 => format!("{{{}}}", rng.pick(&Placeholder::ALL).name()),
                1 => random_word(&mut rng),
                _ => rng.pick(&vocab).clone(),
            };
            text.push('\\');
            text.push_str(&seg);
        }
        check(&deny, &vocab, &text, &mut rng, &mut accepted);
    }
    assert!(accepted > 300, "only {accepted} accepted");
}
