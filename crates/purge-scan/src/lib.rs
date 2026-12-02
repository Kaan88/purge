//! Leftover scanners.
//!
//! Responsibility (ENGINE_PLAN.md §3.2, §5.6): the `Scanner` trait and the scanner catalog. Each scanner
//! turns harvested anchors and index queries into candidates carrying typed evidence and blockers; it never
//! decides a band and never touches the system directly (all reads go through `purge-source`).
//!
//! Milestone: first scanners in M1a, MSI/COM/system scanners in M1b, the rest in M4 (§11.1).

pub mod catalog;
pub mod cls_assoc;
pub mod cls_aumid;
pub mod cls_autoplay;
pub mod cls_fileexts;
pub mod cls_progid;
pub mod cls_protocol;
pub mod cls_regapps;
pub mod cls_toasts;
pub mod cls_verbs;
pub mod com_class;
pub mod com_interface;
pub mod com_media;
pub mod com_shellex;
pub mod framework;
pub mod fs_appdata;
pub mod fs_installdir;
pub mod fs_pkgcache;
pub mod fs_shortcuts;
pub mod fs_uninstaller;
pub mod fs_vendorparent;
pub mod fs_wer;
// M4-PROFILES: other users' leftovers, shown only (not a catalog scanner).
pub mod other_profiles;
// M6-PROBE: places an assistant suggests, looked at with the engine's own rules (not a catalog scanner).
pub mod probe;
pub mod ref_any;
pub mod reg_apppaths;
pub mod reg_arp_msi;
pub mod reg_diag;
pub mod reg_env;
pub mod reg_exekeyed;
pub mod reg_instfolders;
pub mod reg_notify;
pub mod reg_privacy;
pub mod reg_run;
pub mod reg_shareddlls;
pub mod reg_software;
pub mod skeleton;
pub mod sys_appx;
pub mod sys_burndeps;
pub mod sys_firewall;
pub mod sys_service;
pub mod sys_task;
// M4.
pub mod fs_danglinglinks;
pub mod fs_dotfiles;
pub mod fs_installericons;
pub mod fs_prefetch;
pub mod fs_temp;
pub mod reg_activesetup;
pub mod reg_browserext;
pub mod reg_nmh;
pub mod reg_officeaddin;
pub mod sys_defender;
pub mod sys_network;
pub mod x_clickonce;
pub mod x_kb;
pub mod x_squirrel;
pub mod x_systidy;
// M5.
pub mod x_trace;
