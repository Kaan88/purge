//! VM-only checks of the live watch (docs/M5_VM_RUN.md), built as an example and never shipped. Run
//! elevated in an isolated VM.
//!
//! `etw_vm probe OUTDIR [--second]`: starts a session with the broker's providers, then in this process
//! starts children the way the runner does (`JobProcess`, creation time from its retained handle) and
//! does known file operations (create, rename, hard link, delete, overwrite, 2,000 creates, one last
//! create right before the stop). With `--second`, `tracerpt -rt` is attached to the same session as a
//! second real-time consumer first. Writes `probe.rec` (`purge.etw-rec/1`, every event) and
//! `probe.json` (the comparisons).
//!
//! `etw_vm inspect REC OUT.json [--tree IMAGE_PART]...`: reads a recording (`etw_record`, `probe`) and
//! writes the layout census (every provider, id and version seen, and how many of the used ones the
//! decoder refused), the `IssuingThreadId` comparison for every version-1 file event, and, for the
//! processes whose image contains an `IMAGE_PART` and their descendants, every decoded event, the
//! renames with the names that follow them, the delete dispositions and the order of each process's
//! first event against its `ProcessStart`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use purge_broker::trace::{PROVIDERS, raw_event};
use purge_trace::decode::has_unreadable_file_key;
use purge_trace::layouts::{self, KERNEL_FILE, KERNEL_PROCESS};
use purge_trace::record::{Header, Reader, RecordedEvent, RecordedStats, Writer};
use purge_trace::{Event, RawEvent, decode};
use purge_win::etw;
use purge_win::process::{JobProcess, SpawnOptions, TreeWait};
use serde_json::{Value, json};

type Res<T> = Result<T, Box<dyn Error>>;

const CHILDREN: usize = 12;
const MASS: usize = 2000;
const WORK: &str = "m5probe-work";
fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("probe") if args.len() >= 2 => probe(Path::new(&args[1]), args.iter().any(|a| a == "--second")),
        Some("inspect") if args.len() >= 3 => {
            let mut trees = Vec::new();
            let mut it = args[3..].iter();
            while let Some(a) = it.next() {
                if a == "--tree" {
                    trees.push(it.next().ok_or("--tree needs a value")?.to_lowercase());
                }
            }
            inspect(Path::new(&args[1]), Path::new(&args[2]), &trees)
        }
        _ => Err("usage: etw_vm probe OUTDIR [--second] | etw_vm inspect REC OUT.json [--tree IMAGE_PART]...".into()),
    }
}

fn owned(raw: &RawEvent<'_>) -> RecordedEvent {
    RecordedEvent {
        provider: raw.provider,
        id: raw.id,
        version: raw.version,
        opcode: raw.opcode,
        pid: raw.pid,
        tid: raw.tid,
        time: raw.time,
        pointer_size: raw.pointer_size,
        payload: raw.payload.to_vec(),
    }
}

fn name_of(e: &RecordedEvent) -> String {
    match layouts::layout(e.provider, e.id, e.version) {
        Some(l) => l.name.to_owned(),
        None => format!("{}/{}/v{}", e.provider, e.id, e.version),
    }
}

fn issuing(ev: &Event) -> Option<u32> {
    match ev {
        Event::FileDelete { issuing_tid, .. }
        | Event::FileRename { issuing_tid, .. }
        | Event::FileLink { issuing_tid, .. }
        | Event::FileCreateNew { issuing_tid, .. } => *issuing_tid,
        _ => None,
    }
}

/// What every recording gets: the census of (provider, id, version) and the issuing-thread check.
#[derive(Default)]
struct Census {
    seen: BTreeMap<(String, u16, u8), (u64, u64, bool)>,
    tid_equal: u64,
    tid_other: u64,
    tid_none: u64,
    tid_samples: Vec<Value>,
    events: u64,
    unreadable_file_keys: u64,
}

impl Census {
    fn add(&mut self, e: &RecordedEvent, decoded: Option<&Event>) {
        self.events += 1;
        if has_unreadable_file_key(&e.raw()) {
            self.unreadable_file_keys += 1;
        }
        let used = layouts::is_used(e.provider, e.id);
        let slot = self
            .seen
            .entry((e.provider.to_string(), e.id, e.version))
            .or_insert((0, 0, used));
        slot.0 += 1;
        if used && decoded.is_none() {
            slot.1 += 1;
        }
        if e.provider == KERNEL_FILE {
            if let Some(ev) = decoded {
                match issuing(ev) {
                    Some(t) if t == e.tid => self.tid_equal += 1,
                    Some(t) => {
                        self.tid_other += 1;
                        if self.tid_samples.len() < 50 {
                            self.tid_samples.push(json!({"pid": e.pid, "tid": e.tid, "issuing": t, "event": name_of(e), "decoded": format!("{ev:?}")}));
                        }
                    }
                    None if matches!(ev, Event::FileName { .. }) => {}
                    None => self.tid_none += 1,
                }
            }
        }
    }

    fn json(&self) -> Value {
        let rows: Vec<Value> = self
            .seen
            .iter()
            .map(|((p, id, v), (n, refused, used))| {
                let known =
                    layouts::layout(purge_trace::Guid::parse(p).unwrap_or(KERNEL_FILE), *id, *v);
                json!({"provider": p, "id": id, "version": v, "count": n, "used": used,
                       "layout": known.map(|l| l.name), "refused": refused})
            })
            .collect();
        let unparsed: u64 = self.seen.values().map(|s| s.1).sum();
        json!({"events": self.events, "rows": rows, "unparsed_total": unparsed,
               "unreadable_file_keys": self.unreadable_file_keys,
               "issuing_tid": {"equal": self.tid_equal, "other": self.tid_other,
                               "absent_v0": self.tid_none, "other_samples": self.tid_samples}})
    }
}

// ------------------------------------------------------------------------------------------------ probe

struct Op {
    name: &'static str,
    paths: Vec<String>,
}

fn file_ops(work: &Path, ops: &mut Vec<Op>) -> Res<()> {
    let d = work.join("d");
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let mut op = |name: &'static str, paths: Vec<String>| ops.push(Op { name, paths });
    std::fs::create_dir_all(&d)?;
    op("mkdir", vec![s(&d)]);
    std::fs::write(d.join("a.txt"), b"a")?;
    op("create a.txt", vec![s(&d.join("a.txt"))]);
    std::fs::rename(d.join("a.txt"), d.join("b.txt"))?;
    op(
        "rename a.txt -> b.txt (same dir)",
        vec![s(&d.join("a.txt")), s(&d.join("b.txt"))],
    );
    std::fs::create_dir(d.join("sub"))?;
    std::fs::rename(d.join("b.txt"), d.join("sub").join("b2.txt"))?;
    op(
        "rename b.txt -> sub\\b2.txt (other dir)",
        vec![s(&d.join("b.txt")), s(&d.join("sub").join("b2.txt"))],
    );
    std::fs::write(d.join("x.txt"), b"x")?;
    std::fs::write(d.join("y.txt"), b"y")?;
    std::fs::rename(d.join("x.txt"), d.join("y.txt"))?;
    op(
        "rename x.txt -> y.txt (replacing)",
        vec![s(&d.join("x.txt")), s(&d.join("y.txt"))],
    );
    std::fs::hard_link(d.join("sub").join("b2.txt"), d.join("c.txt"))?;
    op(
        "hard link sub\\b2.txt -> c.txt",
        vec![s(&d.join("sub").join("b2.txt")), s(&d.join("c.txt"))],
    );
    std::fs::remove_file(d.join("c.txt"))?;
    op("delete c.txt", vec![s(&d.join("c.txt"))]);
    std::fs::write(d.join("e.txt"), b"1")?;
    std::fs::write(d.join("e.txt"), b"22")?;
    op("create e.txt, then overwrite it", vec![s(&d.join("e.txt"))]);
    for f in ["e.txt", "y.txt"] {
        std::fs::remove_file(d.join(f))?;
    }
    std::fs::remove_file(d.join("sub").join("b2.txt"))?;
    std::fs::remove_dir(d.join("sub"))?;
    std::fs::remove_dir(&d)?;
    op(
        "delete e.txt, y.txt, sub\\b2.txt, rmdir sub, rmdir d",
        vec![s(&d)],
    );
    let mass = work.join("mass");
    std::fs::create_dir_all(&mass)?;
    for i in 0..MASS {
        std::fs::write(mass.join(format!("m5mass-{i:05}.txt")), b"m")?;
    }
    std::fs::remove_dir_all(&mass)?;
    op("2000 creates then remove_dir_all", vec![s(&mass)]);
    Ok(())
}

fn children(report: &mut Vec<Value>) -> Res<()> {
    let sys = purge_win::known_folders::system_windows_dir()?.join("System32");
    let cmd = sys.join("cmd.exe");
    let whoami = sys.join("whoami.exe");
    let options = SpawnOptions {
        hide_console: true,
        ..SpawnOptions::default()
    };
    for i in 0..CHILDREN {
        let line = if i % 2 == 0 {
            format!("\"{}\" /c exit {i}", cmd.display())
        } else {
            format!("\"{}\" /user", whoami.display())
        };
        let child = JobProcess::spawn(&line, &options)?;
        let handle_ctime = child.creation_time()?;
        let wait = child.wait_tree(Duration::from_secs(20), Duration::from_millis(20))?;
        report.push(
            json!({"pid": child.pid(), "command": line, "handle_ctime": handle_ctime,
                           "exited": matches!(wait, TreeWait::Exited { .. })}),
        );
    }
    Ok(())
}

fn start_second(name: &str, out: &Path) -> Res<Child> {
    let sys = purge_win::known_folders::system_windows_dir()?.join("System32");
    Ok(Command::new(sys.join("tracerpt.exe"))
        .args(["-rt", name, "-o"])
        .arg(out)
        .args(["-of", "XML", "-y"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?)
}

fn probe(out: &Path, second: bool) -> Res<()> {
    std::fs::create_dir_all(out)?;
    let work = out.join(WORK);
    if work.exists() {
        std::fs::remove_dir_all(&work)?;
    }
    std::fs::create_dir_all(&work)?;
    let mut header = Header::new(etw::device_map());
    header.system_root = Some(
        purge_win::known_folders::system_windows_dir()?
            .to_string_lossy()
            .into_owned(),
    );
    let mut writer = Writer::new(
        BufWriter::new(File::create(out.join("probe.rec"))?),
        &header,
    )?;
    let me = std::process::id();
    let name = etw::new_session_name()?;
    let session = etw::start(&name, &PROVIDERS, &etw::Config::default())?;
    let stopper = session.stopper();
    let kept: Mutex<Vec<RecordedEvent>> = Mutex::new(Vec::new());
    let mut census = Census::default();
    let mut bad_write = None;
    let mut ops = Vec::new();
    let mut kids = Vec::new();
    let mut second_rec = json!(null);
    let mut last_name = String::new();
    let t0 = Instant::now();
    let stats = thread::scope(|scope| -> Res<etw::Stats> {
        let consumer = scope.spawn(|| {
            session.run(&mut |event| {
                let raw = raw_event(event);
                if bad_write.is_none() {
                    bad_write = writer.write(&raw).err();
                }
                let e = owned(&raw);
                let d = decode(&raw);
                census.add(&e, d.as_ref());
                if raw.pid == me || raw.provider == KERNEL_PROCESS {
                    kept.lock().unwrap_or_else(|p| p.into_inner()).push(e);
                }
            })
        });
        thread::sleep(Duration::from_millis(1500));
        let mut tracer = None;
        if second {
            let xml = out.join("second.xml");
            tracer = Some((start_second(&name, &xml)?, xml));
            thread::sleep(Duration::from_secs(4));
        }
        children(&mut kids)?;
        file_ops(&work, &mut ops)?;
        thread::sleep(Duration::from_millis(1500));
        last_name = work.join("last.txt").to_string_lossy().into_owned();
        std::fs::write(&last_name, b"last")?;
        let stop_at = t0.elapsed();
        stopper.stop()?;
        let stats = consumer.join().map_err(|_| "consumer panicked")??;
        if let Some((mut child, xml)) = tracer {
            let t = Instant::now();
            let mut exit = None;
            while t.elapsed() < Duration::from_secs(60) {
                if let Some(s) = child.try_wait()? {
                    exit = Some(s.code());
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
            if exit.is_none() {
                let _ = child.kill();
            }
            let text = std::fs::read(&xml)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let mut names = HashSet::new();
            for (i, _) in text.match_indices("m5mass-") {
                if let Some(n) = text.get(i + 7..i + 12) {
                    if n.bytes().all(|b| b.is_ascii_digit()) {
                        names.insert(n.to_owned());
                    }
                }
            }
            second_rec = json!({"tracerpt_exit": exit, "xml_bytes": text.len(), "distinct_mass_names": names.len()});
        }
        eprintln!("stopped after {:?}", stop_at);
        Ok(stats)
    })?;
    let mut out_file = writer.finish(RecordedStats {
        events_lost: stats.events_lost,
        buffers_lost: stats.buffers_lost,
    })?;
    out_file.flush()?;
    if let Some(e) = bad_write {
        return Err(e.into());
    }
    let kept = kept.into_inner().unwrap_or_else(|p| p.into_inner());

    // Check 1: ProcessStart.CreateTime against the creation time from the retained handle.
    let mut starts: HashMap<u32, Vec<u64>> = HashMap::new();
    for e in &kept {
        if let Some(Event::ProcessStart {
            pid, create_time, ..
        }) = decode(&e.raw())
        {
            starts.entry(pid).or_default().push(create_time.0);
        }
    }
    let mut ctime_equal = 0;
    for k in &mut kids {
        let pid = k["pid"].as_u64().unwrap_or(0) as u32;
        let want = k["handle_ctime"].as_u64().unwrap_or(0);
        let got = starts.get(&pid).cloned().unwrap_or_default();
        let equal = got.contains(&want);
        if equal {
            ctime_equal += 1;
        }
        k["etw_ctimes"] = json!(got);
        k["equal"] = json!(equal);
    }

    // This process's own file events, decoded, in order.
    let mine: Vec<(usize, &RecordedEvent, Event)> = kept
        .iter()
        .filter(|e| e.pid == me && e.provider == KERNEL_FILE)
        .filter_map(|e| decode(&e.raw()).map(|d| (e, d)))
        .enumerate()
        .map(|(i, (e, d))| (i, e, d))
        .collect();
    let work_part = WORK.to_lowercase();
    let in_work = |p: &Option<String>| {
        p.as_deref()
            .is_some_and(|p| p.to_lowercase().contains(&work_part))
    };
    let mut own_events = Vec::new();
    let mut renames = Vec::new();
    let mut deletes = Vec::new();
    let mut links = Vec::new();
    let mut creates = Vec::new();
    let mut mass_names = HashSet::new();
    let mut last_seen = false;
    let mut tid_eq = 0;
    let mut tid_ne = 0;
    let last_part = "\\last.txt";
    for (i, e, d) in &mine {
        let path = match d {
            Event::FileName { name, .. } => name.clone(),
            Event::FileDelete { path, .. }
            | Event::FileRename { path, .. }
            | Event::FileLink { path, .. }
            | Event::FileCreateNew { path, .. } => path.clone(),
            _ => None,
        };
        if !in_work(&path) {
            continue;
        }
        if let Some(t) = issuing(d) {
            if t == e.tid {
                tid_eq += 1;
            } else {
                tid_ne += 1;
            }
        }
        let lower = path.as_deref().unwrap_or("").to_lowercase();
        if let Event::FileCreateNew { .. } = d {
            if let Some(p) = lower.find("m5mass-") {
                mass_names.insert(lower[p..].to_owned());
            }
            if lower.ends_with(last_part) {
                last_seen = true;
            }
            if !lower.contains("m5mass-") {
                creates.push(json!({"i": i, "path": path}));
            }
        }
        let next_names = |key: u64| -> Vec<Value> {
            mine.iter()
                .filter(|(j, _, _)| j > i)
                .filter_map(|(j, _, d)| match d {
                    Event::FileName { file_key, name } if *file_key == key => {
                        Some(json!({"i": j, "name": name}))
                    }
                    _ => None,
                })
                .take(3)
                .collect()
        };
        let prev_names = |key: u64| -> Vec<Value> {
            mine.iter()
                .filter(|(j, _, _)| j < i)
                .filter_map(|(j, _, d)| match d {
                    Event::FileName { file_key, name } if *file_key == key => {
                        Some(json!({"i": j, "name": name}))
                    }
                    _ => None,
                })
                .collect()
        };
        match d {
            Event::FileRename { file_key, path, issuing_tid } => renames.push(json!({"i": i, "path": path, "file_key": file_key,
                "tid": e.tid, "issuing_tid": issuing_tid, "names_before": prev_names(*file_key), "names_after": next_names(*file_key)})),
            Event::FileLink { file_key, path, issuing_tid } => links.push(json!({"i": i, "path": path, "file_key": file_key,
                "tid": e.tid, "issuing_tid": issuing_tid, "names_after": next_names(*file_key)})),
            Event::FileDelete { file_key, info_class, extra, path, issuing_tid } if !lower.contains("m5mass-") => deletes.push(json!({"i": i,
                "path": path, "file_key": file_key, "info_class": info_class, "extra": extra, "tid": e.tid, "issuing_tid": issuing_tid})),
            _ => {}
        }
        if !lower.contains("m5mass-") {
            own_events.push(json!({"i": i, "event": name_of(e), "version": e.version, "tid": e.tid, "decoded": format!("{d:?}")}));
        }
    }
    let mass_deletes = mine
        .iter()
        .filter(|(_, _, d)| matches!(d, Event::FileDelete { path, .. } if path.as_deref().is_some_and(|p| p.to_lowercase().contains("m5mass-"))))
        .count();
    let report = json!({
        "schema": "purge.m5vm.probe/1",
        "session": name,
        "second_consumer": second,
        "pid": me,
        "stats": {"events_lost": stats.events_lost, "buffers_lost": stats.buffers_lost},
        "ctime": {"children": kids.len(), "equal": ctime_equal, "rows": kids},
        "issuing_tid_own_work": {"equal": tid_eq, "other": tid_ne},
        "ops": ops.iter().map(|o| json!({"op": o.name, "paths": o.paths})).collect::<Vec<_>>(),
        "creates": creates,
        "renames": renames,
        "links": links,
        "deletes": deletes,
        "mass": {"created": MASS, "create_new_seen": mass_names.len(), "delete_path_seen": mass_deletes},
        "last_create_seen": last_seen,
        "last_path": last_name,
        "second": second_rec,
        "census": census.json(),
        "own_work_events": own_events,
    });
    std::fs::write(out.join("probe.json"), serde_json::to_vec_pretty(&report)?)?;
    println!(
        "M5P ctime={}/{} tid_eq={} tid_ne={} renames={} deletes={} mass={}/{} last={} lost={}/{} unparsed={} unreadable_file_keys={} second={}",
        ctime_equal,
        kids.len(),
        tid_eq,
        tid_ne,
        report["renames"].as_array().map_or(0, Vec::len),
        report["deletes"].as_array().map_or(0, Vec::len),
        mass_names.len(),
        MASS,
        last_seen,
        stats.events_lost,
        stats.buffers_lost,
        report["census"]["unparsed_total"],
        census.unreadable_file_keys,
        report["second"]
    );
    std::fs::remove_dir_all(&work)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------- inspect

fn member_json(pid: u32, p: &Proc, stop_index: Option<u64>, before: Option<u64>) -> Value {
    json!({"pid": pid, "parent": p.parent, "image": p.image, "create_time": p.create_time,
        "start_index": p.start_index, "first_other_index": p.first_other, "stop_index": stop_index,
        "events_before_start": before.unwrap_or(0)})
}

struct Proc {
    parent: u32,
    image: String,
    start_index: u64,
    first_other: Option<u64>,
    create_time: u64,
}

fn inspect(rec: &Path, out: &Path, trees: &[String]) -> Res<()> {
    let mut reader = Reader::new(BufReader::new(File::open(rec)?))?;
    let header = reader.header().clone();
    let mut census = Census::default();
    // The tree: processes whose image contains a part, and their descendants (by parent, in stream order).
    let mut procs: HashMap<u32, Proc> = HashMap::new();
    let mut tree: HashSet<u32> = HashSet::new();
    let mut dump: Vec<Value> = Vec::new();
    let mut root_start = None;
    let mut index = 0u64;
    let mut before_start: HashMap<u32, u64> = HashMap::new();
    let mut seen_pids_before: HashMap<u32, u64> = HashMap::new();
    let mut tree_events: Vec<(u64, RecordedEvent, Event)> = Vec::new();
    let mut name_deletes = 0u64;
    let mut members: Vec<Value> = Vec::new();
    while let Some(e) = reader.next_event()? {
        index += 1;
        let d = decode(&e.raw());
        census.add(&e, d.as_ref());
        if let Some(Event::ProcessStart {
            pid,
            create_time,
            parent_pid,
            image,
        }) = &d
        {
            let img = image.clone().unwrap_or_default();
            let lower = img.to_lowercase();
            if header.root.as_ref().is_some_and(|r| r.pid == *pid) {
                root_start = Some(create_time.0);
            }
            let joins =
                trees.iter().any(|t| lower.contains(t.as_str())) || tree.contains(parent_pid);
            if joins {
                tree.insert(*pid);
                if let Some(n) = seen_pids_before.remove(pid) {
                    before_start.insert(*pid, n);
                }
            }
            procs.insert(
                *pid,
                Proc {
                    parent: *parent_pid,
                    image: img,
                    start_index: index,
                    first_other: None,
                    create_time: create_time.0,
                },
            );
        } else if let Some(Event::ProcessStop { pid, create_time }) = &d {
            // A member that ends leaves the tree: its id may be reused by an unrelated process.
            if tree.contains(pid)
                && procs
                    .get(pid)
                    .is_some_and(|p| p.create_time == create_time.0)
            {
                tree.remove(pid);
                if let Some(p) = procs.get(pid) {
                    members.push(member_json(
                        *pid,
                        p,
                        Some(index),
                        before_start.get(pid).copied(),
                    ));
                }
            }
        } else if e.provider != KERNEL_PROCESS && !tree.contains(&e.pid) && !trees.is_empty() {
            // Events of a pid before any ProcessStart of it was seen: counted, in case it later joins.
            if !procs.contains_key(&e.pid) {
                *seen_pids_before.entry(e.pid).or_default() += 1;
            }
        }
        if tree.contains(&e.pid) {
            if let Some(p) = procs.get_mut(&e.pid) {
                if e.provider != KERNEL_PROCESS && p.first_other.is_none() {
                    p.first_other = Some(index);
                }
            }
            if let Some(ev) = d.clone() {
                if dump.len() < 200_000 {
                    dump.push(json!({"i": index, "pid": e.pid, "tid": e.tid, "time": e.time.0, "event": name_of(&e), "version": e.version, "decoded": format!("{ev:?}")}));
                }
                tree_events.push((index, e.clone(), ev));
            } else if layouts::is_used(e.provider, e.id) {
                dump.push(json!({"i": index, "pid": e.pid, "event": name_of(&e), "version": e.version, "refused_len": e.payload.len()}));
            } else if e.provider == KERNEL_FILE && e.id == layouts::FILE_NAME_DELETE {
                // Show every member's NameDelete through the shared v0 NameCreate layout.
                let mut as_create = e.clone();
                as_create.id = layouts::FILE_NAME_CREATE;
                if let Some(Event::FileName { file_key, name }) = decode(&as_create.raw()) {
                    name_deletes += 1;
                    dump.push(json!({"i": index, "pid": e.pid, "tid": e.tid, "time": e.time.0, "event": "NameDelete", "version": e.version, "file_key": file_key, "name": name}));
                }
            }
        }
    }
    let stats = reader.stats();
    let mut renames = Vec::new();
    let mut deletes: BTreeMap<String, u64> = BTreeMap::new();
    let mut delete_rows = Vec::new();
    let mut links = Vec::new();
    for (n, (i, e, d)) in tree_events.iter().enumerate() {
        let after = |key: u64| -> Vec<Value> {
            tree_events[n + 1..]
                .iter()
                .filter(|(_, e2, _)| e2.pid == e.pid)
                .filter_map(|(j, _, d2)| match d2 {
                    Event::FileName { file_key, name } if *file_key == key => {
                        Some(json!({"i": j, "name": name}))
                    }
                    _ => None,
                })
                .take(2)
                .collect()
        };
        let before = |key: u64| -> Vec<Value> {
            tree_events[..n]
                .iter()
                .filter_map(|(j, _, d2)| match d2 {
                    Event::FileName { file_key, name } if *file_key == key => {
                        Some(json!({"i": j, "name": name}))
                    }
                    _ => None,
                })
                .collect()
        };
        match d {
            Event::FileRename { file_key, path, issuing_tid } => renames.push(json!({"i": i, "pid": e.pid, "tid": e.tid,
                "issuing_tid": issuing_tid, "path": path, "file_key": file_key, "names_before": before(*file_key), "names_after": after(*file_key)})),
            Event::FileLink { file_key, path, .. } => links.push(json!({"i": i, "pid": e.pid, "path": path, "names_after": after(*file_key)})),
            Event::FileDelete { info_class, extra, path, file_key, issuing_tid } => {
                *deletes.entry(format!("class={info_class} extra={extra}")).or_default() += 1;
                if delete_rows.len() < 2000 {
                    delete_rows.push(json!({"i": i, "pid": e.pid, "tid": e.tid, "issuing_tid": issuing_tid, "info_class": info_class, "extra": extra, "path": path, "file_key": file_key}));
                }
            }
            _ => {}
        }
    }
    for pid in &tree {
        if let Some(p) = procs.get(pid) {
            members.push(member_json(*pid, p, None, before_start.get(pid).copied()));
        }
    }
    let processes = members;
    let root = header.root.as_ref().map(|r| {
        json!({"pid": r.pid, "handle_start": r.start, "image": r.image,
        "etw_start": root_start, "equal": root_start == Some(r.start)})
    });
    let report = json!({
        "schema": "purge.m5vm.inspect/1",
        "recording": rec.to_string_lossy(),
        "devices": header.devices,
        "stats": stats.map(|s| json!({"events_lost": s.events_lost, "buffers_lost": s.buffers_lost})),
        "root": root,
        "trees": trees,
        "census": census.json(),
        "tree": {"processes": processes, "events": tree_events.len(), "name_deletes": name_deletes, "renames": renames, "links": links,
                 "delete_classes": deletes, "deletes": delete_rows},
    });
    std::fs::write(out, serde_json::to_vec_pretty(&report)?)?;
    let dump_path = PathBuf::from(format!("{}.tree.jsonl", out.display()));
    let mut w = BufWriter::new(File::create(dump_path)?);
    for row in dump {
        serde_json::to_writer(&mut w, &row)?;
        w.write_all(b"\n")?;
    }
    w.flush()?;
    println!(
        "M5I events={} unparsed={} unreadable_file_keys={} tid_eq={} tid_other={} tree_procs={} tree_events={} renames={} lost={:?}",
        census.events,
        report["census"]["unparsed_total"],
        census.unreadable_file_keys,
        census.tid_equal,
        census.tid_other,
        report["tree"]["processes"].as_array().map_or(0, Vec::len),
        tree_events.len(),
        report["tree"]["renames"].as_array().map_or(0, Vec::len),
        report["stats"]
    );
    Ok(())
}
