//! The Settings page: the mockup's cards of rows, with the look's five choices (design, colour,
//! theme, page transition, window backdrop) and a live preview of them, and what the WinUI app's
//! `Views/SettingsView.xaml` has: the rule of what Purge ticks for you, the quarantine's keeping
//! times with "Open quarantine", About with the version and a link to the third-party notices
//! (`THIRD-PARTY-NOTICES.txt` beside Purge.exe), and the launch markers' expander in a
//! development build.
//!
//! M4-EXT-UI adds the card `CardRecords`, "Programs Purge has recorded" (docs/M4_PLAN.md F3), under
//! "Uninstalling": its state line, "Record now" with the run's progress and Cancel, the run's bar
//! and the programs it could not record ([`records_card`]).
//!
//! M4-SETTINGS (docs/M4_PLAN.md F7) adds the choices that work: where a run's quiet switch and
//! restore-point box start (`PrefQuietSwitch`, `PrefRestorePoint`), scan or ask after the
//! uninstaller (`PrefAfterUninstall`), the weak matches' start (`PrefWeakSwitch`), other
//! profiles once the broker serves them (`PrefOtherProfilesSwitch`,
//! [`crate::prefs::OTHER_PROFILES_SERVED`]), and the About card's baseline line
//! (`AboutBaselineText`).
//!
//! Every choice applies at once, to the whole window, and is saved (`prefs`). Nothing here
//! pretends: a row whose subject this version does not let the user change says so and stays as
//! it is (DECISIONS 2026-11-24, "nothing on screen may pretend").

use mdshared_app::backdrop::Backdrop;
use mdshared_ui::dropdown::DROPDOWN_H;
use mdshared_ui::expander;
use mdshared_ui::gfx::{Face, Rect, Rgb, mix};
use mdshared_ui::overlay::draw_keycaps;
use mdshared_ui::scroll::{draw_scrollbar_animated, scrollbar};
use mdshared_ui::toggle::TOGGLE_W;

use crate::look::ThemeChoice;
use crate::look::{Choice, Design, Preset};
use crate::model::{Model, Packs};
use crate::ui::{BUTTON_H, Id, Role, Style, Ui, grow, id};
use crate::view::{DD_AFTER, DD_PREF_RESTORE};
use crate::view::{DD_BACKDROP, DD_PRESET, DD_TRANSITION, LOOK_CHOICE, THEME_CHOICE, View};
use mdshared_ui::segments::{self, SEGMENT_H};
// UI-FULLFROST.
use crate::view::DD_COVERS;
use mdshared_ui::{dropdown, slider};

const ROW_H: f32 = 66.0;
const GAP: f32 = 18.0;
const LABEL_H: f32 = 28.0;
const DD_W: f32 = 240.0;
/// The preview under the appearance rows: the colour swatches and the transition's tile.
const PREVIEW_H: f32 = 132.0;
const SWATCH: f32 = 26.0;
/// The About card: the version line, the credit line and the third-party notices link.
const ABOUT_H: f32 = 104.0;
/// M4-SETTINGS: the About card's baseline line, when `engine.hello` answered.
const BASELINE_H: f32 = 22.0;

/// What a row holds at its right.
enum Control {
    Dropdown(Id),
    /// A segmented row (toolkit #154): its options' id name, their titles and the chosen one.
    /// Each option is `Id(name, n)`, n from 1.
    Segments(&'static str, Vec<&'static str>, usize),
    /// M4-SETTINGS: a switch, and its position.
    Switch(Id, bool),
    /// A switch the user cannot turn: what it says is a fact of this version.
    Locked(Id, bool),
    Button(Id, &'static str),
    /// Lines of text under the title instead of a control.
    Facts(&'static [&'static str]),
    /// UI-FULLFROST: what the backdrop covers, a drop-down that waits while there is no
    /// backdrop (`true`).
    Covers(bool),
    /// UI-FULLFROST: the backdrop's strength, 0 to 100, a slider that waits while there is no
    /// backdrop.
    Strength(u8, bool),
}

struct Row {
    title: &'static str,
    detail: String,
    control: Control,
}

/// The id of the preset swatch at `i`.
pub fn swatch_id(i: usize) -> Id {
    Id("ColourSwatch", i as u32 + 1)
}

pub const PREVIEW_BUTTON: Id = Id("PreviewTransition", 0);

const TICKS: &[&str] = &[
    "After an uninstall, Purge ticks only leftovers it rates Safe. Likely items and weak matches wait for your own tick, and Protected items can never be ticked.",
    "When the uninstaller failed or Purge could not check that the program is gone, the scan is a forced one and nothing is ticked.",
    "You see the whole list and confirm it in Purge's security prompt before anything moves. Everything moved can be put back from History & undo.",
];

fn sections(m: &Model, animates: bool) -> Vec<(&'static str, Vec<Row>)> {
    let row = |title, detail: &str, control| Row {
        title,
        detail: detail.to_string(),
        control,
    };
    let titles = |all: Vec<&'static str>, at: usize| (all, at);
    let (looks, look_at) = titles(
        Design::ALL.iter().map(|d| d.title()).collect(),
        m.prefs.design.index(),
    );
    let (themes, theme_at) = titles(
        ThemeChoice::ALL.iter().map(|t| t.title()).collect(),
        m.prefs.theme.index(),
    );
    let motion = if animates {
        "How a page comes in. None, or Windows' animation effects off, means no motion."
    } else {
        "Windows' animation effects are off, so pages change without motion."
    };
    let mut out = vec![
        (
            "Appearance",
            vec![
                row(
                    "Look",
                    "Standard is calm and roomy; Bold has an icon rail, a command field and rings.",
                    Control::Segments(LOOK_CHOICE, looks, look_at),
                ),
                row(
                    "Colour",
                    "An accent and a tint, in light and dark. High contrast uses the Windows colours.",
                    Control::Dropdown(DD_PRESET),
                ),
                row(
                    "Theme",
                    "Light, dark, or follow Windows.",
                    Control::Segments(THEME_CHOICE, themes, theme_at),
                ),
                row("Page transition", motion, Control::Dropdown(DD_TRANSITION)),
                row(
                    Backdrop::TITLE,
                    "Mica or Acrylic, with either look. Windows 11; off under high contrast.",
                    Control::Dropdown(DD_BACKDROP),
                ),
            ]
            .into_iter()
            .chain(glass_rows(m))
            .collect(),
        ),
        ("Uninstalling", uninstalling_rows(m)),
        (
            "Quarantine",
            vec![row(
                "Keeping times",
                "Files are kept 30 days; registry, service and task backups 180 days. When something expires, Purge offers to delete it and asks first; nothing is deleted on its own.",
                Control::Button(id("OpenQuarantine"), "Open quarantine"),
            )],
        ),
        (
            "Privacy",
            vec![row(
                "Send nothing",
                "Purge has no telemetry. The optional assistant asks before sending a request.",
                Control::Locked(id("SendNothing"), true),
            )],
        ),
    ];
    if m.prefs.design == Design::Bold {
        out.push((
            "Keyboard",
            vec![row(
                "Command palette",
                "Every page and command by name. Ctrl+K opens it from anywhere.",
                Control::Button(id("PaletteButton"), "Open"),
            )],
        ));
    }
    out
}

/// The width the title and detail of a row with a control have.
fn control_room(ui: &mut Ui, row: &Row, w: f32) -> f32 {
    let control_w = match &row.control {
        Control::Dropdown(_) | Control::Covers(_) => DD_W.min(w * 0.4),
        // The slider and, beside it, its number (toolkit `NumberField`) with "%".
        Control::Strength(..) => (DD_W + 60.0).min(w * 0.45),
        Control::Locked(..) | Control::Switch(..) => TOGGLE_W,
        Control::Button(_, label) => ui.button_w(label, None),
        Control::Segments(_, labels, _) => segments::switch_width(ui.p, labels).min(w * 0.5),
        Control::Facts(_) => 0.0,
    };
    w - 36.0 - control_w - 20.0
}

/// The height of a row: a fact row is as tall as its paragraphs, and a detail too long for one
/// line wraps.
fn row_h(ui: &mut Ui, row: &Row, w: f32) -> f32 {
    if let Control::Facts(lines) = &row.control {
        let tw = w - 36.0;
        let body: f32 = lines
            .iter()
            .map(|l| ui.p.paragraph_height(Face::Ui, 13.0, tw, l) + 8.0)
            .sum();
        return 40.0 + body + 6.0;
    }
    let room = control_room(ui, row, w);
    if ui.p.measure(Face::Ui, 12.0, &row.detail) <= room {
        return ROW_H;
    }
    let lines = ui.p.paragraph_height(Face::Ui, 12.0, room, &row.detail);
    (ROW_H - 18.0 + lines).max(ROW_H)
}

pub fn draw(ui: &mut Ui, m: &Model, v: &mut View, content: Rect) {
    let pal = ui.pal;
    let lk = ui.look;
    let left = content.x + lk.margin;
    let room = content.w - 2.0 * lk.margin;
    // Bold keeps a column at the right for the keyboard, when the window has the room.
    let keys_w = if lk.hero && room >= 760.0 + 20.0 + 300.0 {
        340.0_f32.min(room - 780.0)
    } else {
        0.0
    };
    let w = (room - if keys_w > 0.0 { keys_w + 20.0 } else { 0.0 }).min(820.0);
    ui.heading(
        left,
        content.y + 38.0,
        m.page.title(),
        id("SubtitleText"),
        "Changes apply at once and are kept for next time",
        w,
    );
    let shortcut = "Assistant";
    let shortcut_w = ui.button_w(shortcut, None);
    ui.button(
        id("OpenAssistantSettings"),
        Rect::new(
            left + w - shortcut_w,
            content.y + 22.0,
            shortcut_w,
            BUTTON_H,
        ),
        shortcut,
        Style::Subtle,
        None,
        true,
    );

    let top = content.y + 70.0 + (lk.margin - 28.0);
    let view = Rect::new(
        content.x + 1.0,
        top,
        content.w - 2.0,
        content.bottom() - top,
    );
    let animates = ui.cx.anim().animates();
    let secs = sections(m, animates);
    let heights: Vec<Vec<f32>> = secs
        .iter()
        .map(|(_, rows)| rows.iter().map(|r| row_h(ui, r, w)).collect())
        .collect();

    // The markers' text is measured before the layout: the expander is as tall as it shows.
    let markers = markers(m, v);
    let marker_h = 12.0 + markers.len() as f32 * 18.0;
    let exp = id("MarkersExpander");
    let exp_h = if v.dev {
        expander::height(ui.cx.anim(), exp, m.settings.markers_open, marker_h) + 8.0
    } else {
        0.0
    };
    let records_h = records_height(ui, m, w);
    // M4-LEFTOVERS-UI: the cards "Always keep" and "Knowledge packs".
    let keep_h = keep_height(ui, m, w);
    let packs_h = packs_height(ui, m, w);
    let assist_h = super::assist::settings_height(&m.assist);
    let baseline = m.settings.facts.baseline.as_deref();
    let about_h = ABOUT_H + baseline.map_or(0.0, |_| BASELINE_H);
    let total: f32 = heights
        .iter()
        .map(|hs| LABEL_H + hs.iter().sum::<f32>() + GAP)
        .sum::<f32>()
        + LABEL_H
        + records_h
        + GAP
        + LABEL_H
        + keep_h
        + GAP
        + packs_h
        + GAP
        + assist_h
        + GAP
        + PREVIEW_H
        + LABEL_H
        + about_h
        + 8.0
        + exp_h
        + 24.0;
    v.page_area = view;
    v.page_content = total;
    v.assist.settings_offset = total - assist_h - 24.0;
    if m.assist.scroll_to_settings && !v.assist.reveal_settings {
        v.page_scroll
            .jump_to(v.assist.settings_offset, total, view.h);
    }
    v.assist.reveal_settings = m.assist.scroll_to_settings;
    let off = v
        .page_scroll
        .offset(ui.cx.anim(), "settings-scroll", total, view.h);

    // Set again below while the strength's number can be used (`strength_slider`).
    v.strength_field = None;
    let old = ui.clip(view);
    let mut y = view.y + 6.0 - off;
    if keys_w > 0.0 {
        shortcuts(ui, left + w + 20.0, y, keys_w, view);
    }
    let seen = |r: Rect| r.bottom() > view.y + 8.0 && r.y < view.bottom() - 8.0;
    for (s, (title, rows)) in secs.iter().enumerate() {
        section_label(ui, left, y, w, title);
        y += LABEL_H;
        let appearance = s == 0;
        let rows_h: f32 = heights[s].iter().sum();
        let card_h = rows_h + if appearance { PREVIEW_H } else { 0.0 };
        let card = Rect::new(left, y, w, card_h);
        ui.card(card);
        let mut ry = card.y;
        for (k, row) in rows.iter().enumerate() {
            let r = Rect::new(card.x, ry, card.w, heights[s][k]);
            if k > 0 {
                ui.divider(r.x + 1.0, r.y, r.w - 2.0);
            }
            // A row scrolled out of the page declares nothing: its controls could not be seen.
            if seen(r) {
                setting(ui, v, r, row);
            }
            ry += r.h;
        }
        if appearance {
            let r = Rect::new(card.x, ry, card.w, PREVIEW_H);
            ui.divider(r.x + 1.0, r.y, r.w - 2.0);
            if seen(r) {
                preview(ui, m, v, r);
            } else if v.preview_tx.running() {
                v.preview_tx.cancel(ui.cx.anim());
            }
        }
        y += card.h + GAP;
        // M4-EXT-UI: the records card follows the uninstalling rules.
        if *title == "Uninstalling" {
            section_label(ui, left, y, w, "Records");
            y += LABEL_H;
            let card = Rect::new(left, y, w, records_h);
            if card.bottom() > view.y && card.y < view.bottom() {
                records_card(ui, m, card, view);
            }
            y += records_h + GAP;
            // M4-LEFTOVERS-UI: what the Leftovers page keeps and knows.
            section_label(ui, left, y, w, "Leftovers");
            y += LABEL_H;
            let card = Rect::new(left, y, w, keep_h);
            if card.bottom() > view.y && card.y < view.bottom() {
                keep_card(ui, m, card, view);
            }
            y += keep_h + GAP;
            let card = Rect::new(left, y, w, packs_h);
            if card.bottom() > view.y && card.y < view.bottom() {
                packs_card(ui, m, card, view);
            }
            y += packs_h + GAP;
        }
    }

    section_label(ui, left, y, w, "About");
    y += LABEL_H;
    let about = Rect::new(left, y, w, about_h);
    ui.card(about);
    let line = about_line(m);
    let line = ui.p.elide(Face::Ui, 14.0, &line, w - 36.0);
    ui.text(
        id("AboutLine"),
        Face::Ui,
        14.0,
        about.x + 18.0,
        about.y + 26.0,
        &line,
        pal.text,
        w - 36.0,
    );
    let credit = "Leftover scanners include code ported from Bulk Crap Uninstaller (Apache-2.0).";
    let credit = ui.p.elide(Face::Ui, 12.0, credit, w - 36.0);
    ui.p.text(
        Face::Ui,
        12.0,
        about.x + 18.0,
        about.y + 50.0,
        &credit,
        pal.muted,
        w - 36.0,
    );
    if let Some(whole) = baseline {
        let shown = ui.p.elide(Face::Ui, 12.0, whole, w - 36.0);
        ui.text(
            id("AboutBaselineText"),
            Face::Ui,
            12.0,
            about.x + 18.0,
            about.y + 70.0,
            &shown,
            pal.muted,
            w - 36.0,
        );
        ui.say_whole(whole);
    }
    ui.link(
        id("ThirdPartyNoticesLink"),
        about.x + 18.0,
        about.y + about_h - ABOUT_H + 66.0,
        "Third-party notices",
    );
    y += about_h + 8.0;

    if v.dev {
        let area = Rect::new(left, y, w, exp_h - 8.0);
        let head = expander::header_rect(area);
        if seen(head) {
            ui.reg(
                exp,
                head,
                Role::Expander(m.settings.markers_open),
                "Launch markers (this start)",
                true,
            );
        }
        let look = expander::Look {
            hovered: ui.hot(exp),
            pressed: ui.down(exp),
            focused: ui.ringed(exp),
            disabled: false,
        };
        let body = expander::draw_expander_animated(
            ui.p,
            &pal,
            ui.cx.anim(),
            exp,
            area,
            "Launch markers (this start)",
            m.settings.markers_open,
            look,
            marker_h,
        );
        if body.h > 0.5 {
            let inner = ui.clip(body);
            let mut my = body.y + 6.0;
            for line in &markers {
                ui.p.text(
                    Face::Mono,
                    12.0,
                    body.x + 28.0,
                    my + 9.0,
                    line,
                    pal.text,
                    body.w - 40.0,
                );
                my += 18.0;
            }
            ui.reg(id("Markers"), body, Role::Text, &markers.join("; "), false);
            ui.p.restore(inner);
        }
    }
    let assistant = Rect::new(left, y + exp_h + GAP, w, assist_h);
    if seen(assistant) {
        super::assist::settings(ui, m, v, assistant, view);
    }
    ui.p.restore(old);

    if let Some((track, thumb)) = scrollbar(
        Rect::new(view.x, view.y + 2.0, view.w - 3.0, view.h - 4.0),
        total,
        view.h,
        off,
    ) {
        draw_scrollbar_animated(
            ui.p,
            &pal,
            ui.cx.anim(),
            "settings-bar",
            track,
            thumb,
            false,
        );
    }
}

/// "Purge 0.1.9 · engine … · policy …", with "sample data" while the window shows the sample
/// data: the WinUI app's About line.
pub fn about_line(m: &Model) -> String {
    let f = &m.settings.facts;
    let mut parts = vec![format!("Purge {}", f.version)];
    if let Some(engine) = &f.engine {
        parts.push(format!("engine {engine}"));
    }
    if let Some(policy) = &f.policy {
        parts.push(format!("policy {policy}"));
    }
    if f.engine.is_none() {
        parts.push("sample data".to_string());
    }
    parts.join(" \u{b7} ")
}

/// M4-SETTINGS: what `engine.hello` says of the Windows baseline, as the About card says it.
pub fn baseline_line(hello: &purge_rpc::EngineHello) -> String {
    use purge_model::BaselineTrust;
    use purge_rpc::BaselineBuild;
    let what = match hello.baseline.baseline_trust {
        BaselineTrust::Exact => "one made for exactly this Windows",
        BaselineTrust::Merged => "this PC's own, with one of a near Windows",
        BaselineTrust::Local => "this PC's own",
        BaselineTrust::None => "none for this Windows",
    };
    let building = matches!(
        hello.baseline.baseline_build,
        BaselineBuild::Checking | BaselineBuild::Building { .. }
    );
    let more = if building {
        ". This PC's own was being made when Purge started."
    } else {
        ""
    };
    format!("Windows baseline: {what}{more}")
}

/// The titles of "After uninstalling", in its drop-down's order.
pub const AFTER_TITLES: [&str; 2] = ["Scan for leftovers", "Ask"];

/// The "Uninstalling" card: the rule that cannot be changed, the choices a run starts from, and
/// what Purge ticks.
fn uninstalling_rows(m: &Model) -> Vec<Row> {
    let row = |title, detail: &str, control| Row {
        title,
        detail: detail.to_string(),
        control,
    };
    let p = &m.prefs;
    let mut rows = vec![
        row(
            "Ask before every uninstall",
            "Always on: nothing reaches the pipeline without the confirmation.",
            Control::Locked(id("ConfirmEach"), true),
        ),
        row(
            "Prefer quiet uninstall",
            "Where the confirmation's quiet switch starts, for a program that has a quiet command.",
            Control::Switch(id("PrefQuietSwitch"), p.prefer_quiet),
        ),
        row(
            "Restore point",
            "Where the confirmation's restore-point choice starts. A forced removal and a program removed outside Purge have no choice of their own: \"Always\" applies to them, \"Off\" does not.",
            Control::Dropdown(DD_PREF_RESTORE),
        ),
        row(
            "After uninstalling",
            "Scan for leftovers at once, or show the result first with \"Find leftovers\".",
            Control::Dropdown(DD_AFTER),
        ),
        row(
            "Show weak matches",
            "Whether a leftover list starts with the weak matches shown. They are never ticked for you.",
            Control::Switch(id("PrefWeakSwitch"), p.show_weak),
        ),
    ];
    // M5-UI: only where the broker watches (the alpha rule).
    if crate::prefs::watch_served(m.sample()) {
        rows.push(row(
            "Watch what the uninstaller changes",
            "Purge sees which files and registry keys the uninstaller touches while it runs. Nothing leaves this PC.",
            Control::Switch(id("PrefWatchSwitch"), p.watch),
        ));
    }
    if crate::prefs::OTHER_PROFILES_SERVED {
        rows.push(row(
            "Include other user profiles",
            "Also list what other users of this PC have of the program. Listed only: nothing of theirs can be moved.",
            Control::Switch(id("PrefOtherProfilesSwitch"), p.other_profiles),
        ));
    }
    rows.push(row("What Purge ticks for you", "", Control::Facts(TICKS)));
    rows
}

/// The name over a group of settings. The soft look sets it small and in capitals.
fn section_label(ui: &mut Ui, x: f32, y: f32, w: f32, title: &str) {
    let pal = ui.pal;
    if ui.look.soft {
        ui.p.text(
            Face::Semibold,
            11.0,
            x + 2.0,
            y + 14.0,
            &title.to_uppercase(),
            pal.muted,
            w,
        );
    } else {
        ui.p.text(Face::Semibold, 13.0, x, y + 12.0, title, pal.text, w);
    }
}

/// The live preview under the appearance rows: a swatch for each colour preset (a click
/// chooses it), and a tile of two small pages that changes by the chosen transition.
fn preview(ui: &mut Ui, m: &Model, v: &mut View, r: Rect) {
    let pal = ui.pal;
    let x = r.x + 18.0;
    ui.p.text(Face::Ui, 14.0, x, r.y + 24.0, "Preview", pal.text, 200.0);
    ui.p.text(
        Face::Ui,
        12.0,
        x,
        r.y + 44.0,
        if ui.hc {
            "High contrast is on: Windows' colours are used"
        } else {
            "Colours: a click chooses one"
        },
        pal.muted,
        260.0,
    );
    let accent = mdshared_ui::platform::system_accent();
    let cy = r.y + 84.0;
    for (i, preset) in Preset::ALL.iter().enumerate() {
        let sid = swatch_id(i);
        let cx = x + SWATCH / 2.0 + 4.0 + i as f32 * (SWATCH + 12.0);
        let sr = Rect::new(cx - SWATCH / 2.0, cy - SWATCH / 2.0, SWATCH, SWATCH);
        let on = m.prefs.preset == *preset;
        ui.reg(sid, grow(sr, 4.0), Role::Item(on), preset.title(), true);
        if on {
            ui.p.ring(cx, cy, SWATCH / 2.0 + 4.0, 2.0, pal.text, 1.0);
        } else if ui.hot(sid) {
            ui.p.ring(cx, cy, SWATCH / 2.0 + 4.0, 1.0, pal.muted, 1.0);
        }
        if ui.hc {
            // Under a contrast theme the presets wait: an outline each, the chosen one filled.
            let fill = if on { pal.text } else { pal.page };
            ui.p.frame(sr, SWATCH / 2.0, fill, pal.text);
        } else {
            ui.p.rbox(sr, SWATCH / 2.0, preset.swatch(pal.dark, accent));
        }
        if *preset == Preset::Windows && (on || !ui.hc) {
            // The Windows accent's swatch carries four small panes, as the Windows mark does.
            let ink = if ui.hc { pal.page } else { [255, 255, 255] };
            for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
                let q = Rect::new(cx + dx * 3.0 - 2.5, cy + dy * 3.0 - 2.5, 5.0, 5.0);
                ui.p.fill(q, ink);
            }
        }
        ui.ring(sid, grow(sr, 6.0), SWATCH / 2.0 + 6.0);
    }

    // The transition's tile and the button that plays it.
    let bw = ui.button_w("Play transition", None);
    let tile = Rect::new(r.right() - 18.0 - 190.0, r.y + 16.0, 190.0, 100.0);
    let b = Rect::new(tile.x - 16.0 - bw, tile.cy() - BUTTON_H / 2.0, bw, BUTTON_H);
    ui.button(
        PREVIEW_BUTTON,
        b,
        "Play transition",
        Style::Standard,
        None,
        true,
    );
    if v.preview_shown != Some(v.preview_b) {
        if v.preview_shown.is_some()
            && let Some(e) = m
                .prefs
                .transition
                .effect(usize::from(!v.preview_b), usize::from(v.preview_b))
        {
            v.preview_tx.begin(ui.cx.anim(), ui.p, tile, e);
        }
        v.preview_shown = Some(v.preview_b);
    }
    let clip = ui.clip(tile);
    mini_page(ui, tile, v.preview_b);
    ui.p.restore(clip);
    v.preview_tx.apply(ui.cx.anim(), ui.p, tile);
    ui.p.stroke_path(
        &mdshared_ui::gfx::Path::polygon(&[
            (tile.x, tile.y),
            (tile.right(), tile.y),
            (tile.right(), tile.bottom()),
            (tile.x, tile.bottom()),
        ]),
        1.0,
        pal.line,
        1.0,
    );
    ui.reg(
        id("TransitionPreview"),
        tile,
        Role::Text,
        &format!("Preview of {}", m.prefs.transition.title()),
        false,
    );
}

/// One of the preview's two small pages: a list (`false`) or a page of cards (`true`).
fn mini_page(ui: &mut Ui, r: Rect, second: bool) {
    let pal = ui.pal;
    ui.p.fill(r, pal.page);
    let ink = |k: f32| -> Rgb { mix(pal.page, pal.text, k) };
    let x = r.x + 12.0;
    ui.p.rbox(Rect::new(x, r.y + 10.0, 70.0, 8.0), 4.0, ink(0.7));
    if second {
        for i in 0..2 {
            let c = Rect::new(x + i as f32 * 84.0, r.y + 30.0, 76.0, 58.0);
            ui.p.rbox(c, 6.0, ink(0.08));
            ui.p.rbox(Rect::new(c.x + 8.0, c.y + 10.0, 40.0, 6.0), 3.0, ink(0.5));
            ui.p.rbox(
                Rect::new(c.x + 8.0, c.y + 36.0, 50.0, 10.0),
                5.0,
                pal.accent,
            );
        }
    } else {
        for i in 0..4 {
            let row = Rect::new(x, r.y + 30.0 + i as f32 * 16.0, r.w - 24.0, 12.0);
            if i == 1 {
                ui.p.rbox(row, 3.0, mix(pal.page, pal.accent, 0.25));
            }
            ui.p.rbox(
                Rect::new(row.x + 4.0, row.y + 3.0, 8.0, 6.0),
                2.0,
                pal.accent,
            );
            let len = 60.0 + (i * 13 % 30) as f32;
            ui.p.rbox(
                Rect::new(row.x + 18.0, row.y + 3.0, len, 6.0),
                3.0,
                ink(0.45),
            );
        }
    }
}

/// What the keyboard does, each with its keys as the toolkit's keycaps.
const SHORTCUTS: [(&str, &str); 11] = [
    ("Command palette", "Ctrl+K"),
    ("Programs", "Ctrl+1"),
    ("Uninstall pipeline", "Ctrl+2"),
    ("Leftovers", "Ctrl+3"),
    ("History & undo", "Ctrl+4"),
    ("Quarantine", "Ctrl+5"),
    ("Settings", "Ctrl+6"),
    ("Search programs", "Ctrl+F"),
    ("Select every program", "Ctrl+A"),
    ("Uninstall the selected", "Del, Enter"),
    ("Close, or clear the search", "Esc"),
];

/// Bold: the keyboard's column, beside the settings and scrolled with them.
fn shortcuts(ui: &mut Ui, x: f32, y: f32, w: f32, view: Rect) {
    let pal = ui.pal;
    section_label(ui, x, y, w, "Keyboard");
    let row_h = 34.0;
    let card = Rect::new(x, y + LABEL_H, w, SHORTCUTS.len() as f32 * row_h + 12.0);
    ui.card(card);
    for (k, (what, keys)) in SHORTCUTS.into_iter().enumerate() {
        let row = Rect::new(card.x, card.y + 6.0 + k as f32 * row_h, card.w, row_h);
        ui.p.text(
            Face::Ui,
            13.0,
            row.x + 16.0,
            row.cy(),
            what,
            pal.text,
            row.w - 150.0,
        );
        draw_keycaps(
            ui.p,
            &pal,
            Rect::new(row.x, row.y, row.w - 4.0, row.h),
            keys,
        );
        if row.bottom() > view.y + 8.0 && row.y < view.bottom() - 8.0 {
            let said = format!("{what}: {}", keys.replace(", ", " or "));
            ui.reg(Id("Shortcut", k as u32 + 1), row, Role::Text, &said, false);
        }
    }
}

fn markers(m: &Model, v: &View) -> Vec<String> {
    let mut out = vec![match v.first_frame_ms {
        Some(ms) => format!("first frame     {ms:.1} ms after main began"),
        None => "first frame     not drawn yet".to_string(),
    }];
    for (name, ms) in crate::markers::snapshot() {
        out.push(format!("{name:<15} {ms:8.1}"));
    }
    out.push(format!(
        "look            {} \u{b7} {} \u{b7} {} \u{b7} {}",
        m.prefs.design.name(),
        m.prefs.preset.name(),
        m.prefs.transition.name(),
        m.prefs.backdrop.key()
    ));
    out
}

fn setting(ui: &mut Ui, v: &mut View, r: Rect, row: &Row) {
    let pal = ui.pal;
    let x = r.x + 18.0;
    if let Control::Facts(lines) = &row.control {
        let tw = r.w - 36.0;
        ui.p.text(Face::Ui, 14.0, x, r.y + 22.0, row.title, pal.text, tw);
        let mut y = r.y + 40.0;
        for (i, line) in lines.iter().enumerate() {
            let h = ui.p.paragraph(Face::Ui, 13.0, x, y, tw, line, pal.text);
            let at = Rect::new(x, y, tw, h);
            ui.reg(Id("TickRule", i as u32 + 1), at, Role::Text, line, false);
            y += h + 8.0;
        }
        return;
    }
    let tw = control_room(ui, row, r.w);
    let control_w = r.w - 36.0 - 20.0 - tw;
    let wraps = r.h > ROW_H + 0.5;
    let title_y = if wraps { r.y + 22.0 } else { r.cy() - 10.0 };
    ui.p.text(Face::Ui, 14.0, x, title_y, row.title, pal.text, tw);
    if wraps {
        let y = title_y + 10.0;
        ui.p.paragraph(Face::Ui, 12.0, x, y, tw, &row.detail, pal.muted);
    } else {
        let detail = ui.p.elide(Face::Ui, 12.0, &row.detail, tw);
        ui.p.text(Face::Ui, 12.0, x, r.cy() + 10.0, &detail, pal.muted, tw);
    }
    let cx = r.right() - 18.0 - control_w;
    match &row.control {
        Control::Dropdown(did) => {
            let field = Rect::new(cx, r.cy() - DROPDOWN_H / 2.0, control_w, DROPDOWN_H);
            let dd = match *did {
                DD_PRESET => &v.dds.preset,
                DD_BACKDROP => &v.dds.backdrop,
                DD_PREF_RESTORE => &v.dds.pref_restore,
                DD_AFTER => &v.dds.after,
                _ => &v.dds.transition,
            };
            ui.dropdown(*did, field, dd, row.title);
        }
        Control::Switch(sid, on) | Control::Locked(sid, on) => {
            ui.switch(*sid, cx, r.cy(), *on, row.title);
        }
        Control::Button(bid, label) => {
            let b = Rect::new(cx, r.cy() - BUTTON_H / 2.0, control_w, BUTTON_H);
            ui.button(*bid, b, label, Style::Standard, None, true);
        }
        Control::Segments(name, labels, chosen) => {
            let field = Rect::new(cx, r.cy() - SEGMENT_H / 2.0, control_w, SEGMENT_H);
            segmented(ui, field, row.title, name, labels, *chosen);
        }
        Control::Facts(_) => {}
        // UI-FULLFROST.
        Control::Covers(off) => {
            let field = Rect::new(cx, r.cy() - DROPDOWN_H / 2.0, control_w, DROPDOWN_H);
            covers_dropdown(ui, v, field, row.title, *off || ui.hc);
        }
        Control::Strength(value, off) => {
            let field = Rect::new(cx, r.cy() - 16.0, control_w, 32.0);
            strength_slider(ui, v, field, row.title, *value, *off || ui.hc);
        }
    }
}

// ---- M4-EXT-UI: "Programs Purge has recorded" ---------------------------------------------------

/// The records card's title block: the title and the state line beside its button.
const RECORDS_HEAD: f32 = 66.0;
/// One line of the card's progress or of its failed programs.
const RECORDS_LINE: f32 = 20.0;

/// The height of the records card as [`records_card`] lays it out.
fn records_height(ui: &mut Ui, m: &Model, w: f32) -> f32 {
    use purge_ui_model::records::text;
    let r = &m.records.page;
    let tw = w - 36.0;
    let mut h = RECORDS_HEAD + ui.p.paragraph_height(Face::Ui, 12.0, tw, text::CARD_DETAIL) + 12.0;
    if r.progress_text().is_some() {
        h += RECORDS_LINE + 14.0;
    }
    if let Some(bar) = r.notice() {
        h += records_bar(bar).height(ui.p, tw) + 12.0;
    }
    let failed = r.failed_lines();
    if !failed.is_empty() {
        h += RECORDS_LINE * (failed.len() + 1) as f32 + 8.0;
    }
    let notes = r.warning_lines();
    if !notes.is_empty() {
        h += RECORDS_LINE * (notes.len() + 1) as f32 + 8.0;
    }
    h + 6.0
}

/// The toolkit's bar for the card's model bar, for its height (`model_bars::bar` draws it).
fn records_bar<A>(bar: &purge_ui_model::info_bar::InfoBar<A>) -> mdshared_ui::infobar::InfoBar {
    mdshared_ui::infobar::InfoBar::new(
        mdshared_ui::infobar::Severity::Info,
        bar.title.as_str(),
        bar.message.as_str(),
    )
    .closable(bar.closable)
}

/// The records card (`CardRecords`): `RecordStateText`, `RecordNowButton` or, while a run goes
/// on, `RecordCancelButton` with `RecordProgressText` and `RecordProgressBar`; the run's bar
/// (`InfoBarHost`, closed with `RecordBarClose`); and the programs it could not record
/// (`RecordFailedText_n`), then what the run as a whole met (`RecordWarningText_n`). Nothing of it is declared once scrolled out of `view`.
fn records_card(ui: &mut Ui, m: &Model, card: Rect, view: Rect) {
    use purge_ui_model::records::{RecordsPhase, text};
    let pal = ui.pal;
    let r = &m.records.page;
    ui.card(card);
    ui.reg(id("CardRecords"), card, Role::Text, text::CARD_TITLE, false);
    let seen = |y: f32, h: f32| y + h > view.y + 8.0 && y < view.bottom() - 8.0;
    let x = card.x + 18.0;
    let tw = card.w - 36.0;

    // The title, the state line and the button.
    let running = matches!(r.phase(), RecordsPhase::Recording | RecordsPhase::Stopping);
    let (bid, label, enabled) = if running {
        (id("RecordCancelButton"), text::CANCEL, r.can_cancel())
    } else {
        (id("RecordNowButton"), text::RECORD_NOW, r.can_record())
    };
    let bw = ui.button_w(label, None);
    let head_w = tw - bw - 20.0;
    ui.p.text(
        Face::Ui,
        14.0,
        x,
        card.y + 24.0,
        text::CARD_TITLE,
        pal.text,
        head_w,
    );
    let state = r.state_line(&m.records.clock);
    let shown = ui.p.elide(Face::Ui, 13.0, &state, head_w);
    if seen(card.y + 34.0, 20.0) {
        ui.text(
            id("RecordStateText"),
            Face::Ui,
            13.0,
            x,
            card.y + 46.0,
            &shown,
            pal.muted,
            head_w,
        );
        ui.say_whole(&state);
        let b = Rect::new(
            card.right() - 18.0 - bw,
            card.y + 35.0 - BUTTON_H / 2.0,
            bw,
            BUTTON_H,
        );
        ui.button(bid, b, label, Style::Standard, None, enabled);
    }
    let mut y = card.y + RECORDS_HEAD;
    let h =
        ui.p.paragraph(Face::Ui, 12.0, x, y, tw, text::CARD_DETAIL, pal.muted);
    y += h + 12.0;

    // The run's progress.
    if let Some(progress) = r.progress_text() {
        let line = ui.p.elide(Face::Ui, 13.0, &progress, tw);
        if seen(y, RECORDS_LINE) {
            ui.text(
                id("RecordProgressText"),
                Face::Ui,
                13.0,
                x,
                y + 8.0,
                &line,
                pal.text,
                tw,
            );
            ui.say_whole(&progress);
        }
        let track = Rect::new(x, y + RECORDS_LINE + 2.0, tw, 4.0);
        ui.p.rbox(track, 2.0, pal.line);
        let f = r.progress_fraction();
        if let Some(f) = f {
            let ink = if ui.hc { pal.text } else { pal.accent };
            ui.p.rbox(Rect::new(track.x, track.y, track.w * f, track.h), 2.0, ink);
        }
        if seen(track.y, track.h) {
            ui.reg(
                id("RecordProgressBar"),
                track,
                Role::Progress(f),
                "Recording progress",
                false,
            );
        }
        y += RECORDS_LINE + 14.0;
    }

    // The run's bar.
    if let Some(bar) = r.notice() {
        let close = seen(y, 40.0).then_some(id("RecordBarClose"));
        y = super::model_bars::bar(ui, Id("InfoBarHost", 0), x, y, tw, bar, close, &[]) + 12.0;
    }

    // The programs the run could not record.
    let failed = r.failed_lines();
    if !failed.is_empty() {
        ui.p.text(
            Face::Semibold,
            13.0,
            x,
            y + 10.0,
            &text::failed_header(r.failed().len()),
            pal.text,
            tw,
        );
        y += RECORDS_LINE;
        for (k, line) in failed.iter().enumerate() {
            let shown = ui.p.elide(Face::Ui, 12.0, line, tw);
            if seen(y, RECORDS_LINE) {
                ui.text(
                    Id("RecordFailedText", k as u32 + 1),
                    Face::Ui,
                    12.0,
                    x,
                    y + 10.0,
                    &shown,
                    pal.muted,
                    tw,
                );
                ui.say_whole(line);
            }
            y += RECORDS_LINE;
        }
        y += 8.0;
    }

    // What the run as a whole met (`RefreshResult::warnings`).
    let notes = r.warning_lines();
    if !notes.is_empty() {
        ui.p.text(
            Face::Semibold,
            13.0,
            x,
            y + 10.0,
            &text::warnings_header(r.warnings().len()),
            pal.text,
            tw,
        );
        y += RECORDS_LINE;
        for (k, line) in notes.iter().enumerate() {
            let shown = ui.p.elide(Face::Ui, 12.0, line, tw);
            if seen(y, RECORDS_LINE) {
                ui.text(
                    Id("RecordWarningText", k as u32 + 1),
                    Face::Ui,
                    12.0,
                    x,
                    y + 10.0,
                    &shown,
                    pal.muted,
                    tw,
                );
                ui.say_whole(line);
            }
            y += RECORDS_LINE;
        }
    }
}

// ---- M4-LEFTOVERS-UI: "Always keep" and "Knowledge packs" (docs/M4_PLAN.md F6) -----------------

/// The title block of the two cards: the title and its detail paragraph start under it.
const CARD_HEAD: f32 = 44.0;
/// One rule of "Always keep", with its Remove button.
const RULE_H: f32 = 40.0;
/// One pack of "Knowledge packs".
const PACK_H: f32 = 24.0;

const KEEP_TITLE: &str = "Always keep";
const KEEP_DETAIL: &str = "Leftovers you chose to keep: Purge never ticks them and they cannot be ticked. The rules stay in keep.json in your profile; the administrator part never reads them.";
pub const KEEP_NONE: &str = "No rules yet. Choose \"Always keep this\" in a leftover's details.";
const KEEP_DAMAGED: &str = "keep.json could not be read, so no rule applies. Purge leaves the file as it is; fix or delete it to make rules again.";
const PACKS_TITLE: &str = "Knowledge packs";
const PACKS_DETAIL: &str = "Purge knows where these programs leave things. A pack only suggests: what it finds is never ticked for you, and folders it knows hold your data stay unticked.";
const PACKS_READING: &str = "Reading the packs…";
const PACKS_NONE: &str = "This version has no knowledge packs.";

/// The lines under the "Always keep" card's detail: the rules, or why there are none.
fn keep_lines(m: &Model) -> Result<Vec<String>, &'static str> {
    let keep = m.flow.leftovers.keep_rules();
    if keep.is_unreadable() {
        Err(KEEP_DAMAGED)
    } else if keep.rules().is_empty() {
        Err(KEEP_NONE)
    } else {
        Ok(keep.rules().iter().map(|r| r.text()).collect())
    }
}

fn keep_height(ui: &mut Ui, m: &Model, w: f32) -> f32 {
    let tw = w - 36.0;
    let head = CARD_HEAD + ui.p.paragraph_height(Face::Ui, 12.0, tw, KEEP_DETAIL) + 12.0;
    head + match keep_lines(m) {
        Ok(rules) => rules.len() as f32 * RULE_H,
        Err(why) => ui.p.paragraph_height(Face::Ui, 13.0, tw, why),
    } + 18.0
}

/// The card `CardKeep`: `KeepRuleList`, each rule's `KeepRuleText_n` and `KeepRuleRemove_n`.
/// While keep.json cannot be read it says so and offers no Remove (the file is not written over).
fn keep_card(ui: &mut Ui, m: &Model, card: Rect, view: Rect) {
    let pal = ui.pal;
    ui.card(card);
    ui.reg(id("CardKeep"), card, Role::Text, KEEP_TITLE, false);
    let seen = |y: f32, h: f32| y + h > view.y + 8.0 && y < view.bottom() - 8.0;
    let x = card.x + 18.0;
    let tw = card.w - 36.0;
    ui.p.text(Face::Ui, 14.0, x, card.y + 24.0, KEEP_TITLE, pal.text, tw);
    let mut y = card.y + CARD_HEAD;
    y +=
        ui.p.paragraph(Face::Ui, 12.0, x, y, tw, KEEP_DETAIL, pal.muted) + 12.0;
    let lines = keep_lines(m);
    let list_h = match &lines {
        Ok(rules) => rules.len() as f32 * RULE_H,
        Err(why) => ui.p.paragraph_height(Face::Ui, 13.0, tw, why),
    };
    let summary = match &lines {
        Ok(rules) if rules.len() == 1 => "1 rule".to_owned(),
        Ok(rules) => format!("{} rules", rules.len()),
        Err(why) => (*why).to_owned(),
    };
    if seen(y, list_h.max(1.0)) {
        ui.reg(
            id("KeepRuleList"),
            Rect::new(x, y, tw, list_h.max(1.0)),
            Role::Text,
            &summary,
            false,
        );
    }
    match lines {
        Err(why) => {
            ui.p.paragraph(Face::Ui, 13.0, x, y, tw, why, pal.text);
        }
        Ok(rules) => {
            let bw = ui.button_w("Remove", None);
            for (k, line) in rules.iter().enumerate() {
                let n = k as u32 + 1;
                if seen(y, RULE_H) {
                    let room = tw - bw - 16.0;
                    let shown = ui.p.elide(Face::Mono, 12.0, line, room);
                    ui.text(
                        Id("KeepRuleText", n),
                        Face::Mono,
                        12.0,
                        x,
                        y + RULE_H / 2.0,
                        &shown,
                        pal.text,
                        room,
                    );
                    ui.say_whole(line);
                    let b = Rect::new(
                        card.right() - 18.0 - bw,
                        y + (RULE_H - BUTTON_H) / 2.0,
                        bw,
                        BUTTON_H,
                    );
                    ui.button(
                        Id("KeepRuleRemove", n),
                        b,
                        "Remove",
                        Style::Standard,
                        None,
                        m.flow.leftovers.can_edit_keep_rules(),
                    );
                }
                y += RULE_H;
            }
        }
    }
}

/// The lines under the "Knowledge packs" card's detail.
fn pack_lines(m: &Model) -> Result<Vec<String>, String> {
    match &m.settings.packs {
        Packs::Reading => Err(PACKS_READING.to_owned()),
        Packs::Failed(why) => Err(format!("The packs could not be listed: {why}")),
        Packs::Listed(packs) if packs.is_empty() => Err(PACKS_NONE.to_owned()),
        Packs::Listed(packs) => Ok(packs
            .iter()
            .map(|p| {
                format!(
                    "{} \u{b7} version {} \u{b7} {}",
                    p.title,
                    p.version,
                    p.programs.join(", ")
                )
            })
            .collect()),
    }
}

fn packs_height(ui: &mut Ui, m: &Model, w: f32) -> f32 {
    let tw = w - 36.0;
    let head = CARD_HEAD + ui.p.paragraph_height(Face::Ui, 12.0, tw, PACKS_DETAIL) + 12.0;
    head + match pack_lines(m) {
        Ok(packs) => packs.len() as f32 * PACK_H,
        Err(why) => ui.p.paragraph_height(Face::Ui, 13.0, tw, &why),
    } + 18.0
}

/// The card `CardPacks`: `KbPackList`, one `KbPackText_n` per pack the engine has (`kb.list`).
/// Read-only: there is no per-pack switch in M4.
fn packs_card(ui: &mut Ui, m: &Model, card: Rect, view: Rect) {
    let pal = ui.pal;
    ui.card(card);
    ui.reg(id("CardPacks"), card, Role::Text, PACKS_TITLE, false);
    let seen = |y: f32, h: f32| y + h > view.y + 8.0 && y < view.bottom() - 8.0;
    let x = card.x + 18.0;
    let tw = card.w - 36.0;
    ui.p.text(Face::Ui, 14.0, x, card.y + 24.0, PACKS_TITLE, pal.text, tw);
    let mut y = card.y + CARD_HEAD;
    y +=
        ui.p.paragraph(Face::Ui, 12.0, x, y, tw, PACKS_DETAIL, pal.muted) + 12.0;
    let lines = pack_lines(m);
    let list_h = match &lines {
        Ok(packs) => packs.len() as f32 * PACK_H,
        Err(why) => ui.p.paragraph_height(Face::Ui, 13.0, tw, why),
    };
    let summary = match &lines {
        Ok(packs) if packs.len() == 1 => "1 pack".to_owned(),
        Ok(packs) => format!("{} packs", packs.len()),
        Err(why) => why.clone(),
    };
    if seen(y, list_h.max(1.0)) {
        ui.reg(
            id("KbPackList"),
            Rect::new(x, y, tw, list_h.max(1.0)),
            Role::Text,
            &summary,
            false,
        );
    }
    match lines {
        Err(why) => {
            ui.p.paragraph(Face::Ui, 13.0, x, y, tw, &why, pal.text);
        }
        Ok(packs) => {
            for (k, line) in packs.iter().enumerate() {
                if seen(y, PACK_H) {
                    let shown = ui.p.elide(Face::Ui, 13.0, line, tw);
                    ui.text(
                        Id("KbPackText", k as u32 + 1),
                        Face::Ui,
                        13.0,
                        x,
                        y + PACK_H / 2.0,
                        &shown,
                        pal.text,
                        tw,
                    );
                    ui.say_whole(line);
                }
                y += PACK_H;
            }
        }
    }
}

// ---- UI-FULLFROST: the backdrop's cover and strength ------------------------------------------

/// The slider of the backdrop's strength.
pub const STRENGTH: Id = Id("BackdropStrength", 0);

/// The two rows under "Window backdrop". They wait while there is no backdrop.
fn glass_rows(m: &Model) -> Vec<Row> {
    let off = m.prefs.backdrop == Backdrop::Off;
    let g = m.prefs.glass;
    let (covers, strength) = if off {
        (
            "Choose Mica or Acrylic to use these.".to_string(),
            "Choose Mica or Acrylic to use these.".to_string(),
        )
    } else {
        (
            "Only the title row and the rail, or the whole window: the page and its cards too."
                .to_string(),
            "How much of the backdrop shows through. 100% is the most that keeps text readable."
                .to_string(),
        )
    };
    vec![
        Row {
            title: "Backdrop covers",
            detail: covers,
            control: Control::Covers(off),
        },
        Row {
            title: "Backdrop strength",
            detail: strength,
            control: Control::Strength(g.strength, off),
        },
    ]
}

/// The drop-down of what the backdrop covers; drawn quiet and passed over while `off`.
fn covers_dropdown(ui: &mut Ui, v: &View, field: Rect, title: &str, off: bool) {
    let dd = &v.dds.covers;
    if !off {
        return ui.dropdown(DD_COVERS, field, dd, title);
    }
    let pal = ui.pal;
    let role = Role::Combo {
        value: dd.selected_label().to_string(),
        open: false,
    };
    ui.reg_disabled(DD_COVERS, field, role, title);
    let look = dropdown::Look {
        hovered: false,
        focused: false,
        disabled: true,
    };
    dropdown::draw_dropdown_animated(ui.p, &pal, ui.cx.anim(), DD_COVERS, field, dd, look);
}

/// The id of the strength's number beside the slider.
pub const STRENGTH_VALUE: Id = Id("BackdropStrengthValue", 0);
/// The number box's width: "100" and the step buttons.
const STRENGTH_NUM_W: f32 = 68.0;

/// The strength's slider in `field`, then its number (the toolkit's `NumberField`, the same
/// range and step: typed, stepped by its buttons, the arrows, Page Up and Down and the wheel)
/// and "%"; drawn quiet and passed over while `off`. The slider: the arrows move it by 5 %, Page
/// Up and Down by 25 %. The number's events are `PurgeApp::strength_event`.
fn strength_slider(ui: &mut Ui, v: &mut View, field: Rect, title: &str, value: u8, off: bool) {
    use mdshared_ui::controls::number;
    let pal = ui.pal;
    let pct_w = 16.0;
    let num_h = number::HEIGHT.min(field.h);
    let num = Rect::new(
        field.right() - pct_w - STRENGTH_NUM_W,
        field.cy() - num_h / 2.0,
        STRENGTH_NUM_W,
        num_h,
    );
    let r = Rect::new(field.x, field.y, num.x - 10.0 - field.x, field.h);
    let fv = f32::from(value);
    if off {
        ui.reg_disabled(STRENGTH, r, Role::Slider(fv), title);
    } else {
        ui.reg(STRENGTH, r, Role::Slider(fv), title, true);
    }
    let s = slider::Slider::new(0.0, 100.0, fv).step(crate::glass::STEP);
    let look = slider::Look {
        hot: !off && ui.hot(STRENGTH),
        pressed: !off && ui.down(STRENGTH),
        focused: !off && ui.ringed(STRENGTH),
        disabled: off,
        buffered: None,
    };
    slider::draw_animated(ui.p, &pal, ui.cx.anim(), STRENGTH, r, &s, look);

    // The number shows the value the rest of the window has, unless the keyboard is on it with
    // typed text not yet committed (Enter or leaving it commits).
    let focused = !off && ui.focus.is_focused(STRENGTH_VALUE) && ui.cx.focused();
    let n = &mut v.strength_num;
    if (!focused || n.is_committed()) && n.value() != f64::from(value) {
        n.set_value(f64::from(value));
    }
    let label = format!("{title}, percent");
    if off {
        ui.reg_disabled(STRENGTH_VALUE, num, Role::Spin(f32::from(value)), &label);
    } else {
        ui.reg(
            STRENGTH_VALUE,
            num,
            Role::Spin(f32::from(value)),
            &label,
            true,
        );
        v.strength_field = Some((num, v.strength_num.input_area(num, ui.p.scale)));
    }
    let look = number::Look {
        focused,
        disabled: off,
        hovered: if off {
            number::Hit::Outside
        } else {
            v.strength_hover
        },
        high_contrast: ui.hc,
    };
    number::draw_blinking(
        ui.p,
        &pal,
        ui.cx.anim(),
        "strength-caret",
        v.blink,
        num,
        &mut v.strength_num,
        look,
    );
    let ink = if off { pal.faint } else { pal.text };
    ui.p.text_right(Face::Ui, 13.0, field.right(), field.cy(), "%", ink);
}

/// A segmented row's options in `field` (toolkit `segments`, #154): drawn as the Programs page's
/// tabs are, each option an `Id(name, n)` radio button of the group `title`. Only the chosen one
/// is a Tab stop; the arrows, Home and End move the choice (`PurgeApp::key`).
fn segmented(
    ui: &mut Ui,
    field: Rect,
    title: &'static str,
    name: &'static str,
    labels: &[&'static str],
    chosen: usize,
) {
    let pal = ui.pal;
    let hovered = (0..labels.len()).find(|k| ui.hot(Id(name, *k as u32 + 1)));
    let rects = segments::draw_segments_animated(
        ui.p,
        &pal,
        ui.cx.anim(),
        name,
        field,
        labels,
        Some(chosen),
        hovered,
    );
    for (k, (r, label)) in rects.iter().zip(labels).enumerate() {
        let sid = Id(name, k as u32 + 1);
        let on = k == chosen;
        ui.reg(sid, *r, Role::Segment { on, group: title }, label, on);
        ui.ring(sid, *r, 4.0);
    }
}
