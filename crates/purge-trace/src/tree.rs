//! The watched set of processes, "the tree" (docs/M5_PLAN.md §2.3), from `ProcessStart` and
//! `ProcessStop` events.
//!
//! - A process is (id, creation time): after its stop, or a start of another process with its id
//!   (the stop was lost), the id is no longer a member (T3, process id reuse).
//! - The root is given (broker route: the runner's process) or found (medium route: the first start of
//!   the frozen command's executable whose parent chain reaches the pipe client within three steps,
//!   T4). A same-named image whose chain misses the client is refused, and the search goes on.
//! - A child joins only if its parent is a member and its image is inside a validated root or exe of
//!   the fingerprint, made by the tree itself, or a reviewed Windows helper (`helpers.rs`). Any other
//!   child is a foreign child, counted, and nothing it starts can join (its parent is no member).
//!
//! What is kept of a process outside the tree: nothing, but on the medium route, until the root is
//! found, the id and parent id of processes started by the client's own descendants (at most three
//! steps down), which is what the parent chain needs.

use std::collections::HashMap;

use purge_model::FileTime;

use crate::helpers::is_helper;
use crate::paths::{DeviceMap, file_name, fold, is_within};

/// Most live members; a child over it is left out as a foreign child.
pub const MAX_MEMBERS: usize = 10_000;
/// Most processes remembered for the medium route's parent chain.
pub const MAX_CHAIN: usize = 10_000;
/// How many steps the medium route's root may be below the pipe client (§2.3).
pub const CHAIN_STEPS: u8 = 3;

/// How the root of the tree is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Root {
    /// Broker route: the process the runner created.
    Known {
        /// Its id.
        pid: u32,
        /// Its creation time (`GetProcessTimes`).
        start: FileTime,
        /// Its image (a path or a file name); the file name is the trace's `by`.
        image: String,
    },
    /// Medium route: the broker picks the root out itself.
    Find {
        /// The executable of the command `prepare` froze, as a DOS path.
        image: String,
        /// The pipe client the broker checked (the UI).
        client: u32,
        /// `(pid, parent pid)` of processes running when the watch started, as the broker listed
        /// them (the engine below the UI); only those below the client are kept.
        running: Vec<(u32, u32)>,
    },
}

/// What a child's image is judged against (rules a and c; rule b is the tree's own creations).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    /// The fingerprint's validated roots and exes, as DOS paths.
    pub roots: Vec<String>,
    /// `%SystemRoot%` (`C:\Windows`).
    pub system_root: String,
}

#[derive(Debug)]
struct Member {
    start: FileTime,
    /// The image's file name (`by`).
    image: String,
}

/// The medium route's search for the root.
#[derive(Debug)]
struct Finder {
    image: String,
    /// Steps below the client of each process that could still be on a root's chain.
    depth: HashMap<u32, u8>,
}

/// The tree.
#[derive(Debug)]
pub struct Tree {
    rules: Rules,
    members: HashMap<u32, Member>,
    finder: Option<Finder>,
    processes: u32,
    foreign: u32,
}

impl Tree {
    /// A tree with its root, or searching for it.
    #[must_use]
    pub fn new(root: Root, rules: Rules) -> Self {
        let mut tree = Self {
            rules,
            members: HashMap::new(),
            finder: None,
            processes: 0,
            foreign: 0,
        };
        match root {
            Root::Known { pid, start, image } => {
                let image = file_name(&image).to_owned();
                tree.join(pid, start, image);
            }
            Root::Find {
                image,
                client,
                running,
            } => {
                let mut depth = HashMap::from([(client, 0u8)]);
                // A parent may be listed after its child: walk the list once per step.
                for _ in 0..CHAIN_STEPS {
                    for &(pid, parent) in &running {
                        if let Some(&d) = depth.get(&parent) {
                            if d < CHAIN_STEPS - 1
                                && depth.len() < MAX_CHAIN
                                && !depth.contains_key(&pid)
                            {
                                depth.insert(pid, d + 1);
                            }
                        }
                    }
                }
                tree.finder = Some(Finder {
                    image: fold(&image),
                    depth,
                });
            }
        }
        tree
    }

    fn join(&mut self, pid: u32, start: FileTime, image: String) {
        self.members.insert(pid, Member { start, image });
        self.processes = self.processes.saturating_add(1);
    }

    /// Whether the root is known (always on the broker route).
    #[must_use]
    pub fn root_found(&self) -> bool {
        self.finder.is_none()
    }

    /// The image name of the live member `pid`, if it is one.
    #[must_use]
    pub fn member(&self, pid: u32) -> Option<&str> {
        self.members.get(&pid).map(|m| m.image.as_str())
    }

    /// Members still running.
    #[must_use]
    pub fn live(&self) -> usize {
        self.members.len()
    }

    /// Every process that was a member.
    #[must_use]
    pub fn processes(&self) -> u32 {
        self.processes
    }

    /// Children of members left out.
    #[must_use]
    pub fn foreign_children(&self) -> u32 {
        self.foreign
    }

    /// A process started. `image` is its kernel name; `made_by_tree` tells whether the tree created a
    /// file or directory (a DOS path).
    pub fn on_start(
        &mut self,
        pid: u32,
        start: FileTime,
        parent: u32,
        image: Option<&str>,
        devices: &DeviceMap,
        made_by_tree: &dyn Fn(&str) -> bool,
    ) {
        if let Some(m) = self.members.get(&pid) {
            if m.start == start {
                return; // the same process (the root, already known)
            }
            // Another process with a member's id: the member ended and its stop was lost.
            self.members.remove(&pid);
        }
        let dos = image.and_then(|i| devices.map(i));
        let name = image.map(|i| file_name(i).to_owned()).unwrap_or_default();

        if let Some(finder) = &mut self.finder {
            let parent_depth = finder.depth.get(&parent).copied();
            finder.depth.remove(&pid);
            let Some(d) = parent_depth else {
                return;
            };
            if d < CHAIN_STEPS && dos.as_deref().is_some_and(|i| fold(i) == finder.image) {
                self.finder = None;
                self.join(pid, start, name);
                return;
            }
            if d + 1 < CHAIN_STEPS && finder.depth.len() < MAX_CHAIN {
                finder.depth.insert(pid, d + 1);
            }
            return;
        }

        if !self.members.contains_key(&parent) {
            return;
        }
        let belongs = dos.as_deref().is_some_and(|img| {
            self.rules
                .roots
                .iter()
                .any(|r| !r.is_empty() && is_within(img, r))
                || made_by_tree(img)
                || is_helper(img, &self.rules.system_root)
        });
        if belongs && self.members.len() < MAX_MEMBERS {
            self.join(pid, start, name);
        } else {
            self.foreign = self.foreign.saturating_add(1);
        }
    }

    /// A process ended.
    pub fn on_stop(&mut self, pid: u32, start: FileTime) {
        if self.members.get(&pid).is_some_and(|m| m.start == start) {
            self.members.remove(&pid);
        }
        if let Some(finder) = &mut self.finder {
            finder.depth.remove(&pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn devices() -> DeviceMap {
        DeviceMap::new(&[(r"\Device\HarddiskVolume3".into(), "C:".into())])
    }

    fn rules() -> Rules {
        Rules {
            roots: vec![r"C:\Program Files\App".into()],
            system_root: r"C:\Windows".into(),
        }
    }

    const NO: &dyn Fn(&str) -> bool = &|_| false;
    const V: &str = r"\Device\HarddiskVolume3";

    fn known() -> Tree {
        Tree::new(
            Root::Known {
                pid: 100,
                start: FileTime(1),
                image: r"C:\Program Files\App\uninst.exe".into(),
            },
            rules(),
        )
    }

    #[test]
    fn children_join_by_the_three_rules_and_foreign_ones_do_not() {
        let mut t = known();
        let d = devices();
        let made = |p: &str| is_within(p, r"C:\Users\u\AppData\Local\Temp\~nsu.tmp");
        t.on_start(
            101,
            FileTime(2),
            100,
            Some(&format!(r"{V}\Program Files\App\helper.exe")),
            &d,
            NO,
        );
        t.on_start(
            102,
            FileTime(2),
            100,
            Some(&format!(r"{V}\Users\u\AppData\Local\Temp\~nsu.tmp\Au_.exe")),
            &d,
            &made,
        );
        t.on_start(
            103,
            FileTime(2),
            102,
            Some(&format!(r"{V}\Windows\System32\cmd.exe")),
            &d,
            NO,
        );
        t.on_start(
            104,
            FileTime(2),
            103,
            Some(&format!(r"{V}\Program Files\Mozilla Firefox\firefox.exe")),
            &d,
            NO,
        );
        t.on_start(
            105,
            FileTime(2),
            104,
            Some(&format!(r"{V}\Windows\System32\cmd.exe")),
            &d,
            NO,
        );
        t.on_start(
            106,
            FileTime(2),
            7,
            Some(&format!(r"{V}\Program Files\App\x.exe")),
            &d,
            NO,
        );
        assert_eq!(t.member(101), Some("helper.exe"));
        assert_eq!(t.member(102), Some("Au_.exe"));
        assert_eq!(t.member(103), Some("cmd.exe"));
        assert_eq!(t.member(104), None, "a browser is foreign");
        assert_eq!(t.member(105), None, "and so is what it starts");
        assert_eq!(t.member(106), None, "not a child of the tree");
        assert_eq!((t.processes(), t.foreign_children(), t.live()), (4, 1, 4));
        // An image that cannot be mapped or read is foreign.
        t.on_start(
            107,
            FileTime(2),
            100,
            Some(r"\Device\Mup\srv\App\x.exe"),
            &d,
            NO,
        );
        t.on_start(108, FileTime(2), 100, None, &d, NO);
        assert_eq!(t.foreign_children(), 3);
    }

    #[test]
    fn a_reused_process_id_is_another_process() {
        let mut t = known();
        let d = devices();
        let cmd = format!(r"{V}\Windows\System32\cmd.exe");
        t.on_start(101, FileTime(5), 100, Some(&cmd), &d, NO);
        assert!(t.member(101).is_some());
        // A stop with another creation time is of an earlier process with that id.
        t.on_stop(101, FileTime(4));
        assert!(t.member(101).is_some());
        t.on_stop(101, FileTime(5));
        assert!(t.member(101).is_none());
        // Its id reused by a process whose parent is not in the tree: not a member.
        t.on_start(101, FileTime(9), 7, Some(&cmd), &d, NO);
        assert!(t.member(101).is_none());
        // A stop that was lost: a start with a member's id ends the member.
        t.on_start(102, FileTime(5), 100, Some(&cmd), &d, NO);
        t.on_start(102, FileTime(9), 7, Some(&cmd), &d, NO);
        assert!(t.member(102).is_none());
        // The root's own start event (same time) changes nothing.
        t.on_start(100, FileTime(1), 4, Some(&cmd), &d, NO);
        assert_eq!(t.member(100), Some("uninst.exe"));
        assert_eq!(t.processes(), 3);
    }

    #[test]
    fn the_medium_root_is_found_only_below_the_client() {
        let d = devices();
        let exe = r"C:\Users\u\AppData\Local\Programs\App\Uninstall App.exe";
        let image = format!(r"{V}\Users\u\AppData\Local\Programs\App\Uninstall App.exe");
        let find = || {
            Tree::new(
                Root::Find {
                    image: exe.into(),
                    client: 10,
                    // The engine (20) runs below the UI (10); 30 is someone else's.
                    running: vec![(21, 20), (20, 10), (30, 1)],
                },
                rules(),
            )
        };
        // A same-named image started by another process is refused; the search goes on.
        let mut t = find();
        t.on_start(50, FileTime(1), 30, Some(&image), &d, NO);
        assert!(!t.root_found());
        t.on_start(51, FileTime(1), 20, Some(&image), &d, NO);
        assert!(t.root_found());
        assert_eq!(t.member(51), Some("Uninstall App.exe"));
        assert_eq!(t.member(50), None);
        // Three steps: client 10 → 20 → 21 → root is allowed; a fourth is not.
        let mut t = find();
        t.on_start(
            60,
            FileTime(1),
            21,
            Some(&format!(r"{V}\Windows\System32\cmd.exe")),
            &d,
            NO,
        );
        t.on_start(61, FileTime(1), 60, Some(&image), &d, NO);
        assert!(!t.root_found(), "four steps below the client");
        t.on_start(62, FileTime(1), 21, Some(&image), &d, NO);
        assert!(t.root_found());
        // A chain process that ended and whose id was reused no longer leads to the client.
        let mut t = find();
        t.on_stop(20, FileTime(0));
        t.on_start(20, FileTime(7), 30, Some(&image), &d, NO);
        t.on_start(70, FileTime(8), 20, Some(&image), &d, NO);
        assert!(!t.root_found());
        assert_eq!(t.processes(), 0);
    }
}
