//! VM-only live capture, built as an example and never shipped. Run elevated in an isolated VM:
//! cargo run -p purge-broker --example etw_record -- OUTPUT SECONDS [ROOT_PID]
//! The file contains raw events from the selected kernel providers, including system-wide paths.

use std::error::Error;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use purge_broker::trace::{PROVIDERS, raw_event};
use purge_trace::record::{Header, RecordedRoot, RecordedStats, Writer};
use purge_win::etw;
use purge_win::process::{QueryProcessHandle, process_image_path};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: etw_record OUTPUT SECONDS [ROOT_PID], with SECONDS in 1..=3600";
    let path = args.next().ok_or(usage)?;
    let seconds = args
        .next()
        .and_then(|s| s.to_str()?.parse::<u64>().ok())
        .ok_or(usage)?;
    let root = args
        .next()
        .map(|s| s.to_str().and_then(|s| s.parse::<u32>().ok()).ok_or(usage))
        .transpose()?;
    if !(1..=3600).contains(&seconds) || args.next().is_some() {
        return Err(usage.into());
    }

    let mut header = Header::new(etw::device_map());
    header.system_root = Some(
        purge_win::known_folders::system_windows_dir()?
            .to_string_lossy()
            .into_owned(),
    );
    if let Some(pid) = root {
        let handle = QueryProcessHandle::open(pid)?;
        let start = handle.creation_time()?;
        let image = process_image_path(pid)?.ok_or("cannot read root image")?;
        header.root = Some(RecordedRoot {
            pid,
            start,
            image: image.to_string_lossy().into_owned(),
        });
    }
    let out = BufWriter::new(File::create_new(path)?);
    let mut writer = Writer::new(out, &header)?;
    let name = etw::new_session_name()?;
    let session = etw::start(&name, &PROVIDERS, &etw::Config::default())?;
    let stopper = session.stopper();
    let (done, recording) = mpsc::channel::<()>();
    let timer = thread::Builder::new()
        .name("etw-record-stop".into())
        .spawn(move || {
            if recording
                .recv_timeout(Duration::from_secs(seconds))
                .is_err()
            {
                stopper.stop()
            } else {
                Ok(())
            }
        })?;
    println!("Recording {name}");
    let mut bad_write = None;
    let stats = session.run(&mut |event| {
        if bad_write.is_none() {
            bad_write = writer.write(&raw_event(event)).err();
        }
    });
    let _ = done.send(());
    timer
        .join()
        .map_err(|_| io::Error::other("recorder timer panicked"))??;
    if let Some(error) = bad_write {
        return Err(error.into());
    }
    let stats = stats?;
    let mut out = writer.finish(RecordedStats {
        events_lost: stats.events_lost,
        buffers_lost: stats.buffers_lost,
    })?;
    out.flush()?;
    Ok(())
}
