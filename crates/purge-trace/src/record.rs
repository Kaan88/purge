//! `purge.etw-rec/1`: an event stream saved as text, so a watch can be recorded in the VM and replayed
//! in a test (docs/M5_PLAN.md §4 M5-PARSE, §6). One JSON object per line:
//!
//! ```text
//! {"schema":"purge.etw-rec/1","devices":[["\\Device\\HarddiskVolume3","C:"]]}
//! {"provider":"22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716","id":1,"version":4,"opcode":1,"pid":4,"tid":8,"time":133000000000000000,"pointer_size":8,"payload":"0a1b…"}
//! …
//! {"stats":{"events_lost":0,"buffers_lost":0}}
//! ```
//!
//! The first line is the header (the drive table, and what the recorder knew of the root and
//! `%SystemRoot%`); then one line per event with its payload in lower-case hex; the last line may give
//! the session's loss counts. Unknown members are refused, as everywhere in the repo. A recording holds
//! whatever the recorder was given: the broker's recorder (M5-BROKER, `examples/etw_record.rs`) is for
//! the VM only and is not shipped.
//!
//! The reader is bounded: a line longer than [`MAX_LINE`] or a payload longer than [`MAX_PAYLOAD`]
//! (the most ETW puts in one event) is an error, so a hostile file cannot make it allocate without
//! limit per line.

use std::io::{self, BufRead, Read, Write};

use purge_model::FileTime;
use serde::{Deserialize, Serialize};

use crate::raw::{Guid, RawEvent};

/// The schema id of the header line.
pub const SCHEMA: &str = "purge.etw-rec/1";
/// Most bytes of one event's payload (ETW's limit for one event is 64 KiB).
pub const MAX_PAYLOAD: usize = 64 * 1024;
/// Most bytes of one line: a whole payload in hex and 4 KiB more (132 KiB).
pub const MAX_LINE: usize = 2 * MAX_PAYLOAD + 4096;
/// Most events [`Reader::read_all`] reads into memory; a longer recording is read with
/// [`Reader::next_event`].
pub const MAX_READ_ALL: usize = 1_000_000;

/// Why a recording cannot be read or written.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// Reading or writing failed.
    #[error("recording: {0}")]
    Io(#[from] io::Error),
    /// Line `line` (from 1) is not what `purge.etw-rec/1` allows.
    #[error("recording line {line}: {reason}")]
    Bad {
        /// The line, counted from 1.
        line: u64,
        /// What is wrong.
        reason: String,
    },
    /// An event's payload is longer than [`MAX_PAYLOAD`].
    #[error("an event payload of {0} bytes is over the {MAX_PAYLOAD}-byte limit")]
    PayloadTooLong(usize),
}

/// What the recorder knew of the root process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedRoot {
    /// Its id.
    pub pid: u32,
    /// Its creation time.
    pub start: u64,
    /// Its image path.
    pub image: String,
}

/// The header line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// Always [`SCHEMA`].
    pub schema: String,
    /// The drive table read at session start: `(\Device\HarddiskVolume3, C:)`.
    pub devices: Vec<(String, String)>,
    /// The root, when the recorder knew it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<RecordedRoot>,
    /// `%SystemRoot%`, when the recorder gave it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_root: Option<String>,
}

impl Header {
    /// A header with the drive table only.
    #[must_use]
    pub fn new(devices: Vec<(String, String)>) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            devices,
            root: None,
            system_root: None,
        }
    }
}

/// The session's loss counts, the optional last line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedStats {
    /// `EventsLost`.
    pub events_lost: u64,
    /// Real-time buffers lost.
    pub buffers_lost: u64,
}

/// An event read back: [`RecordedEvent::raw`] lends it to the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedEvent {
    /// The provider.
    pub provider: Guid,
    /// The event id.
    pub id: u16,
    /// The version.
    pub version: u8,
    /// The opcode.
    pub opcode: u8,
    /// The logging process.
    pub pid: u32,
    /// The logging thread.
    pub tid: u32,
    /// The header's time stamp.
    pub time: FileTime,
    /// 4 or 8 as recorded (the decoder refuses anything else).
    pub pointer_size: u8,
    /// The payload.
    pub payload: Vec<u8>,
}

impl RecordedEvent {
    /// The event as the reducer takes it.
    #[must_use]
    pub fn raw(&self) -> RawEvent<'_> {
        RawEvent {
            provider: self.provider,
            id: self.id,
            version: self.version,
            opcode: self.opcode,
            pid: self.pid,
            tid: self.tid,
            time: self.time,
            pointer_size: self.pointer_size,
            payload: &self.payload,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventLine {
    provider: String,
    id: u16,
    version: u8,
    opcode: u8,
    pid: u32,
    tid: u32,
    time: u64,
    pointer_size: u8,
    payload: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatsLine {
    stats: RecordedStats,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Line {
    Event(EventLine),
    Stats(StatsLine),
}

/// Writes a recording.
#[derive(Debug)]
pub struct Writer<W: Write> {
    out: W,
}

impl<W: Write> Writer<W> {
    /// Starts a recording with its header line.
    pub fn new(mut out: W, header: &Header) -> Result<Self, RecordError> {
        serde_json::to_writer(&mut out, header).map_err(io::Error::from)?;
        out.write_all(b"\n")?;
        Ok(Self { out })
    }

    /// Writes one event.
    pub fn write(&mut self, raw: &RawEvent<'_>) -> Result<(), RecordError> {
        if raw.payload.len() > MAX_PAYLOAD {
            return Err(RecordError::PayloadTooLong(raw.payload.len()));
        }
        let line = EventLine {
            provider: raw.provider.to_string(),
            id: raw.id,
            version: raw.version,
            opcode: raw.opcode,
            pid: raw.pid,
            tid: raw.tid,
            time: raw.time.0,
            pointer_size: raw.pointer_size,
            payload: hex(raw.payload),
        };
        serde_json::to_writer(&mut self.out, &line).map_err(io::Error::from)?;
        self.out.write_all(b"\n")?;
        Ok(())
    }

    /// Ends the recording with the loss counts and gives the writer back.
    pub fn finish(mut self, stats: RecordedStats) -> Result<W, RecordError> {
        serde_json::to_writer(&mut self.out, &StatsLine { stats }).map_err(io::Error::from)?;
        self.out.write_all(b"\n")?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// Reads a recording one event at a time.
#[derive(Debug)]
pub struct Reader<R: BufRead> {
    input: R,
    header: Header,
    stats: Option<RecordedStats>,
    line: u64,
    buf: Vec<u8>,
}

impl<R: BufRead> Reader<R> {
    /// Opens a recording and reads its header.
    pub fn new(input: R) -> Result<Self, RecordError> {
        let mut reader = Self {
            input,
            header: Header::new(Vec::new()),
            stats: None,
            line: 0,
            buf: Vec::new(),
        };
        let Some(text) = reader.next_line()? else {
            return Err(reader.bad("the header line is missing"));
        };
        let header: Header =
            serde_json::from_str(&text).map_err(|e| reader.bad(&format!("header: {e}")))?;
        if header.schema != SCHEMA {
            return Err(reader.bad(&format!("schema is {:?}, not {SCHEMA}", header.schema)));
        }
        reader.header = header;
        Ok(reader)
    }

    /// The header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The loss counts, once the stats line was read.
    #[must_use]
    pub fn stats(&self) -> Option<RecordedStats> {
        self.stats
    }

    /// The next event, or `None` at the end. Nothing may follow the stats line.
    pub fn next_event(&mut self) -> Result<Option<RecordedEvent>, RecordError> {
        let Some(text) = self.next_line()? else {
            return Ok(None);
        };
        if self.stats.is_some() {
            return Err(self.bad("a line after the stats line"));
        }
        let line: Line = serde_json::from_str(&text)
            .map_err(|e| self.bad(&format!("not an event or stats line: {e}")))?;
        let e = match line {
            Line::Stats(s) => {
                self.stats = Some(s.stats);
                return match self.next_line()? {
                    None => Ok(None),
                    Some(_) => Err(self.bad("a line after the stats line")),
                };
            }
            Line::Event(e) => e,
        };
        let provider = Guid::parse(&e.provider)
            .ok_or_else(|| self.bad(&format!("provider {:?} is not a GUID", e.provider)))?;
        let payload =
            unhex(&e.payload).ok_or_else(|| self.bad("payload is not lower-case hex bytes"))?;
        if payload.len() > MAX_PAYLOAD {
            return Err(RecordError::PayloadTooLong(payload.len()));
        }
        Ok(Some(RecordedEvent {
            provider,
            id: e.id,
            version: e.version,
            opcode: e.opcode,
            pid: e.pid,
            tid: e.tid,
            time: FileTime(e.time),
            pointer_size: e.pointer_size,
            payload,
        }))
    }

    /// Every remaining event, at most [`MAX_READ_ALL`].
    pub fn read_all(&mut self) -> Result<Vec<RecordedEvent>, RecordError> {
        let mut out = Vec::new();
        while let Some(e) = self.next_event()? {
            if out.len() >= MAX_READ_ALL {
                return Err(self.bad(&format!(
                    "more than {MAX_READ_ALL} events; read them one at a time"
                )));
            }
            out.push(e);
        }
        Ok(out)
    }

    fn bad(&self, reason: &str) -> RecordError {
        RecordError::Bad {
            line: self.line,
            reason: reason.to_owned(),
        }
    }

    /// The next line without its end, at most [`MAX_LINE`] bytes; `None` at the end of the input.
    fn next_line(&mut self) -> Result<Option<String>, RecordError> {
        self.buf.clear();
        let limit = (MAX_LINE + 2) as u64;
        let n = (&mut self.input)
            .take(limit)
            .read_until(b'\n', &mut self.buf)?;
        if n == 0 {
            return Ok(None);
        }
        self.line += 1;
        if self.buf.last() == Some(&b'\n') {
            self.buf.pop();
            if self.buf.last() == Some(&b'\r') {
                self.buf.pop();
            }
        } else if n as u64 == limit {
            return Err(self.bad(&format!("longer than {MAX_LINE} bytes")));
        }
        if self.buf.len() > MAX_LINE {
            return Err(self.bad(&format!("longer than {MAX_LINE} bytes")));
        }
        let text =
            String::from_utf8(std::mem::take(&mut self.buf)).map_err(|_| self.bad("not UTF-8"))?;
        Ok(Some(text))
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    b.chunks_exact(2)
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture;

    fn sample() -> Vec<fixture::Ev> {
        vec![
            fixture::start(4, 100, 7, 4, r"\Device\HarddiskVolume3\a.exe"),
            fixture::delete(100, 9, r"\Device\HarddiskVolume3\x\y.txt"),
            fixture::stop(100, 7),
        ]
    }

    fn write(events: &[fixture::Ev]) -> Vec<u8> {
        let mut header = Header::new(vec![(r"\Device\HarddiskVolume3".into(), "C:".into())]);
        header.system_root = Some(r"C:\Windows".into());
        let mut w = Writer::new(Vec::new(), &header).unwrap();
        for e in events {
            w.write(&e.raw()).unwrap();
        }
        w.finish(RecordedStats {
            events_lost: 3,
            buffers_lost: 1,
        })
        .unwrap()
    }

    #[test]
    fn a_recording_round_trips() {
        let events = sample();
        let bytes = write(&events);
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert_eq!(text.lines().count(), 5);
        assert!(text.starts_with(r#"{"schema":"purge.etw-rec/1","devices":[["\\Device\\HarddiskVolume3","C:"]],"system_root":"C:\\Windows"}"#));
        let mut r = Reader::new(bytes.as_slice()).unwrap();
        assert_eq!(r.header().devices.len(), 1);
        let read = r.read_all().unwrap();
        assert_eq!(read.len(), 3);
        for (a, b) in read.iter().zip(&events) {
            assert_eq!(a.raw(), b.raw());
        }
        assert_eq!(
            r.stats(),
            Some(RecordedStats {
                events_lost: 3,
                buffers_lost: 1
            })
        );
        // CRLF line ends read the same.
        let crlf = text.replace('\n', "\r\n");
        let mut r = Reader::new(crlf.as_bytes()).unwrap();
        assert_eq!(r.read_all().unwrap().len(), 3);
    }

    #[test]
    fn bad_recordings_are_refused() {
        let good = String::from_utf8(write(&sample())).unwrap();
        let lines: Vec<&str> = good.lines().collect();
        let with = |i: usize, line: &str| {
            let mut l = lines.clone();
            l[i] = line;
            l.join("\n")
        };
        let read = |text: &str| -> Result<Vec<RecordedEvent>, RecordError> {
            Reader::new(text.as_bytes())?.read_all()
        };
        assert!(read("").is_err());
        assert!(read(&with(0, r#"{"schema":"purge.etw-rec/2","devices":[]}"#)).is_err());
        assert!(
            read(&with(
                0,
                r#"{"schema":"purge.etw-rec/1","devices":[],"x":1}"#
            ))
            .is_err()
        );
        let event = lines[1];
        for (from, to) in [
            (r#""payload":""#, r#""payload":"0"#),
            (r#""payload":""#, r#""payload":"zz"#),
            (r#""payload":""#, r#""payload":"AB"#),
            (r#""provider":"22fb"#, r#""provider":"{2fb"#),
            (r#""id":1,"#, r#""id":70000,"#),
            (r#""pid":"#, r#""extra":1,"pid":"#),
        ] {
            assert!(event.contains(from), "{from}");
            let bad = event.replacen(from, to, 1);
            assert!(read(&with(1, &bad)).is_err(), "{bad}");
        }
        // Nothing after the stats line.
        assert!(read(&format!("{good}{}\n", lines[1])).is_err());
        // A line over the limit, and a payload over the limit.
        let long = format!(
            r#"{{"provider":"22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716","id":1,"version":4,"opcode":0,"pid":1,"tid":1,"time":0,"pointer_size":8,"payload":"{}"}}"#,
            "00".repeat(MAX_PAYLOAD + 1)
        );
        assert!(matches!(
            read(&with(1, &long)),
            Err(RecordError::PayloadTooLong(_))
        ));
        let longer = format!("{}\n", "x".repeat(MAX_LINE + 10));
        assert!(read(&with(1, &longer)).is_err());
        let big = vec![0u8; MAX_PAYLOAD + 1];
        let mut w = Writer::new(Vec::new(), &Header::new(Vec::new())).unwrap();
        let events = sample();
        let mut raw = events[0].raw();
        raw.payload = &big;
        assert!(matches!(w.write(&raw), Err(RecordError::PayloadTooLong(_))));
        for e in [
            RecordError::PayloadTooLong(1),
            RecordError::Bad {
                line: 1,
                reason: "x".into(),
            },
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
