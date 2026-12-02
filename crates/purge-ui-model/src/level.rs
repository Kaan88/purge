//! Purge's level against the Windows desktop's (UI-LEVEL).
//!
//! The medium engine runs a medium-route uninstaller only when its token has the user and the
//! elevation of the desktop shell's (M3 design 3.5), and it inherits `Purge.exe`'s token. So an
//! elevated Purge of the shell's user cannot run those uninstallers. At its start, before the engine
//! is started, Purge compares its own token with the shell owner's ([`decide`]):
//!
//! - same user, Purge elevated, the shell not, and not already restarted: Purge starts itself again
//!   at the user's level through the shell and ends ([`Start::Relaunch`]);
//! - same user and elevation: nothing to do ([`Start::Run`]);
//! - anything else: a bar says why the uninstallers that run at the user's level cannot run
//!   ([`Start::Bar`] with a [`LevelBar`]), with "Restart normally" where a restart helps.
//!
//! The engine's refusal of `uninstall.run_user` by that rule carries its reason
//! ([`LevelRefusal`]); [`LevelBar::from_refusal`] maps it to the same bar, so the user never reads
//! the engine's message with its SIDs. The rule itself is the engine's and does not change here.

use purge_rpc::error::LevelRefusal;

use crate::info_bar::{InfoBar, Severity};

/// The two facts of a token the level check compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// The user SID in string form (`S-1-5-21-...`).
    pub user_sid: String,
    /// `TokenElevation`.
    pub elevated: bool,
}

/// What Purge does at its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Purge and the desktop are at the same level: start as usual.
    Run,
    /// Start Purge again at the user's level through the shell, then end this copy. If the start
    /// fails, show [`LevelBar::Elevated`].
    Relaunch,
    /// Start as usual and show this bar.
    Bar(LevelBar),
}

/// Why uninstallers that run at the user's level cannot run from this Purge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelBar {
    /// Same user; Purge is elevated and the desktop is not. "Restart normally" helps.
    Elevated,
    /// "Restart normally" was tried by hand and the shell did not take it.
    RestartFailed,
    /// Purge runs as another account than the desktop's ("run as different user"). A restart as
    /// this account would not help, so none is offered.
    OtherUser,
    /// There is no desktop shell window, so Purge cannot show that it runs at the user's level.
    NoShell,
    /// Same user; the desktop is elevated and Purge is not.
    ShellAbove,
}

/// A button of a level bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelAction {
    /// "Restart normally": start Purge again at the user's level through the shell and end this
    /// copy.
    RestartNormally,
    /// "Dismiss": close the bar.
    Dismiss,
}

/// The words of the level bars: Purge's own.
pub mod text {
    /// The button that starts Purge again at the user's level.
    pub const RESTART_NORMALLY: &str = "Restart normally";
    /// The button that closes the bar.
    pub const DISMISS: &str = "Dismiss";
    /// The title of the Uninstall page's bar when the engine refused the run by the level rule.
    pub const NOT_RUN_TITLE: &str = "The uninstaller was not run.";
    /// [`super::LevelBar::Elevated`].
    pub const ELEVATED: &str = "Purge was started as administrator. Uninstallers that run at \
                                your level need Purge at your level.";
    /// [`super::LevelBar::RestartFailed`].
    pub const RESTART_FAILED: &str = "Purge could not restart itself at your level. Close it and \
                                      start it again from the Start menu or the desktop.";
    /// [`super::LevelBar::OtherUser`].
    pub const OTHER_USER: &str = "Purge runs under another account than the Windows desktop, so \
                                  uninstallers that run at your level cannot run from it. Start \
                                  Purge from the account that is signed in.";
    /// [`super::LevelBar::NoShell`].
    pub const NO_SHELL: &str = "Purge cannot find the Windows desktop, so it cannot run \
                                uninstallers at your level. Start Purge again once the desktop \
                                is back.";
    /// [`super::LevelBar::ShellAbove`].
    pub const SHELL_ABOVE: &str = "The Windows desktop runs as administrator and Purge does not, \
                                   so uninstallers that run at your level cannot run. Sign out \
                                   and in again, then start Purge.";
}

/// What Purge does at its start, from its own token, the shell owner's (`None`: no shell window)
/// and whether this copy was started by a relaunch (the guard: a relaunched copy never relaunches
/// again, so the two can never loop). The caller decides first whether to check at all: a run with
/// sample data or nobody at the keyboard (`--sample`, `--script`, the bench) does not.
pub fn decide(own: &Token, shell: Option<&Token>, restarted: bool) -> Start {
    let Some(shell) = shell else {
        return Start::Bar(LevelBar::NoShell);
    };
    if !own.user_sid.eq_ignore_ascii_case(&shell.user_sid) {
        return Start::Bar(LevelBar::OtherUser);
    }
    match (own.elevated, shell.elevated) {
        (a, b) if a == b => Start::Run,
        (true, false) if restarted => Start::Bar(LevelBar::Elevated),
        (true, false) => Start::Relaunch,
        _ => Start::Bar(LevelBar::ShellAbove),
    }
}

impl LevelBar {
    /// The bar for the engine's refusal of `uninstall.run_user` by the level rule.
    pub fn from_refusal(refusal: LevelRefusal) -> LevelBar {
        match refusal {
            LevelRefusal::AboveShell => LevelBar::Elevated,
            LevelRefusal::OtherUser => LevelBar::OtherUser,
            LevelRefusal::NoShell => LevelBar::NoShell,
            LevelRefusal::BelowShell => LevelBar::ShellAbove,
        }
    }

    /// The sentence the bar says.
    pub fn message(self) -> &'static str {
        match self {
            LevelBar::Elevated => text::ELEVATED,
            LevelBar::RestartFailed => text::RESTART_FAILED,
            LevelBar::OtherUser => text::OTHER_USER,
            LevelBar::NoShell => text::NO_SHELL,
            LevelBar::ShellAbove => text::SHELL_ABOVE,
        }
    }

    /// Whether "Restart normally" helps: only for Purge elevated above the desktop of its own user.
    pub fn can_restart(self) -> bool {
        matches!(self, LevelBar::Elevated | LevelBar::RestartFailed)
    }

    /// Its buttons, in order: "Restart normally" where it helps, then "Dismiss".
    pub fn actions(self) -> Vec<LevelAction> {
        let mut out = Vec::with_capacity(2);
        if self.can_restart() {
            out.push(LevelAction::RestartNormally);
        }
        out.push(LevelAction::Dismiss);
        out
    }

    /// The bar as the pages draw it: a warning with no title and no close button ("Dismiss" is
    /// its own button); its main action is "Restart normally" where it helps.
    pub fn info_bar(self) -> InfoBar<LevelAction> {
        let bar = InfoBar::new(Severity::Warning, "", self.message(), false);
        if self.can_restart() {
            bar.with_action(LevelAction::RestartNormally)
        } else {
            bar
        }
    }
}

impl LevelAction {
    /// The button's label.
    pub fn label(self) -> &'static str {
        match self {
            LevelAction::RestartNormally => text::RESTART_NORMALLY,
            LevelAction::Dismiss => text::DISMISS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1-2-3-1001";
    const ADMIN: &str = "S-1-5-21-1-2-3-500";

    fn token(user_sid: &str, elevated: bool) -> Token {
        Token {
            user_sid: user_sid.into(),
            elevated,
        }
    }

    #[test]
    fn same_user_elevated_above_a_medium_shell_relaunches() {
        assert_eq!(
            decide(&token(ME, true), Some(&token(ME, false)), false),
            Start::Relaunch
        );
        // SIDs compare without case.
        assert_eq!(
            decide(
                &token(ME, true),
                Some(&token(&ME.to_lowercase(), false)),
                false
            ),
            Start::Relaunch
        );
    }

    #[test]
    fn the_guard_flag_never_relaunches_again() {
        assert_eq!(
            decide(&token(ME, true), Some(&token(ME, false)), true),
            Start::Bar(LevelBar::Elevated)
        );
    }

    #[test]
    fn another_user_gets_the_bar_and_no_restart() {
        for (own, shell) in [(true, false), (false, false), (true, true), (false, true)] {
            let start = decide(&token(ADMIN, own), Some(&token(ME, shell)), false);
            assert_eq!(start, Start::Bar(LevelBar::OtherUser), "{own} {shell}");
        }
        assert!(!LevelBar::OtherUser.can_restart());
        assert_eq!(LevelBar::OtherUser.actions(), vec![LevelAction::Dismiss]);
    }

    #[test]
    fn no_shell_gets_the_bar() {
        for elevated in [true, false] {
            for restarted in [true, false] {
                assert_eq!(
                    decide(&token(ME, elevated), None, restarted),
                    Start::Bar(LevelBar::NoShell)
                );
            }
        }
        assert!(!LevelBar::NoShell.can_restart());
    }

    #[test]
    fn the_same_level_runs() {
        assert_eq!(
            decide(&token(ME, false), Some(&token(ME, false)), false),
            Start::Run
        );
        // UAC off: both halves are elevated.
        assert_eq!(
            decide(&token(ME, true), Some(&token(ME, true)), false),
            Start::Run
        );
        assert_eq!(
            decide(&token(ME, false), Some(&token(ME, false)), true),
            Start::Run
        );
    }

    #[test]
    fn a_shell_above_purge_gets_the_bar_and_no_restart() {
        assert_eq!(
            decide(&token(ME, false), Some(&token(ME, true)), false),
            Start::Bar(LevelBar::ShellAbove)
        );
        assert!(!LevelBar::ShellAbove.can_restart());
    }

    #[test]
    fn the_engine_refusal_maps_to_the_same_bars() {
        assert_eq!(
            LevelBar::from_refusal(LevelRefusal::AboveShell),
            LevelBar::Elevated
        );
        assert_eq!(
            LevelBar::from_refusal(LevelRefusal::OtherUser),
            LevelBar::OtherUser
        );
        assert_eq!(
            LevelBar::from_refusal(LevelRefusal::NoShell),
            LevelBar::NoShell
        );
        assert_eq!(
            LevelBar::from_refusal(LevelRefusal::BelowShell),
            LevelBar::ShellAbove
        );
    }

    #[test]
    fn the_bars_speak_plainly() {
        assert_eq!(
            LevelBar::Elevated.message(),
            "Purge was started as administrator. Uninstallers that run at your level need Purge \
             at your level."
        );
        assert_eq!(
            LevelBar::Elevated.actions(),
            vec![LevelAction::RestartNormally, LevelAction::Dismiss]
        );
        assert_eq!(LevelAction::RestartNormally.label(), "Restart normally");
        assert_eq!(LevelAction::Dismiss.label(), "Dismiss");
        for bar in [
            LevelBar::Elevated,
            LevelBar::RestartFailed,
            LevelBar::OtherUser,
            LevelBar::NoShell,
            LevelBar::ShellAbove,
        ] {
            let info = bar.info_bar();
            assert_eq!(info.message, bar.message());
            assert!(!info.closable);
            assert_eq!(
                info.action,
                bar.can_restart().then_some(LevelAction::RestartNormally)
            );
            // Never the engine's words: no SID, no "runtime".
            assert!(!bar.message().contains("S-1-"), "{bar:?}");
            assert!(!bar.message().contains("runtime"), "{bar:?}");
        }
    }
}
