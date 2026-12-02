//! The input of this crate: one event as the session delivered it, before anything of it is read.
//!
//! purge-trace may not depend on purge-win (T10), so it cannot take M5-ETW's `purge_win::etw::RawEvent`.
//! [`RawEvent`] mirrors that contract (docs/M5_PLAN.md §4, M5-ETW) member for member, and [`Guid`] has
//! the member layout of the Win32 `GUID`; the broker copies one into the other, nothing is converted.

use std::fmt;

use purge_model::FileTime;

/// A provider id, with the members of the Win32 `GUID` (so the broker copies the four members across).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Guid {
    /// The first 8 hex digits.
    pub data1: u32,
    /// The next 4.
    pub data2: u16,
    /// The next 4.
    pub data3: u16,
    /// The last 16, as bytes in their written order.
    pub data4: [u8; 8],
}

impl Guid {
    /// The GUID written `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` read as one number, digit for digit.
    #[must_use]
    pub const fn from_u128(v: u128) -> Self {
        let d4 = (v as u64).to_be_bytes();
        Self {
            data1: (v >> 96) as u32,
            data2: (v >> 80) as u16,
            data3: (v >> 64) as u16,
            data4: d4,
        }
    }

    /// The inverse of [`Guid::from_u128`].
    #[must_use]
    pub const fn to_u128(self) -> u128 {
        ((self.data1 as u128) << 96)
            | ((self.data2 as u128) << 80)
            | ((self.data3 as u128) << 64)
            | u64::from_be_bytes(self.data4) as u128
    }

    /// Reads the written form `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (either case, no braces).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 36 {
            return None;
        }
        let mut v: u128 = 0;
        for (i, &c) in b.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return None;
                }
                continue;
            }
            let d = (c as char).to_digit(16)?;
            v = (v << 4) | u128::from(d);
        }
        Some(Self::from_u128(v))
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.data4;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1, self.data2, self.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }
}

/// One event as the session delivered it: the header members the reducer needs and the payload,
/// unread. Mirrors `purge_win::etw::RawEvent` (M5-ETW); the broker fills one from the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawEvent<'a> {
    /// The provider that wrote it.
    pub provider: Guid,
    /// The event id within the provider.
    pub id: u16,
    /// The layout version of that event id.
    pub version: u8,
    /// The opcode (not used to decode: an event is known by id and version).
    pub opcode: u8,
    /// The process the event was logged in.
    pub pid: u32,
    /// The thread it was logged in.
    pub tid: u32,
    /// The header's time stamp.
    pub time: FileTime,
    /// 4 or 8: the size of a `win:Pointer` field (the header's 32-bit / 64-bit flag).
    pub pointer_size: u8,
    /// The user data, untrusted.
    pub payload: &'a [u8],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_round_trips() {
        let text = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
        let g = Guid::parse(text).unwrap();
        assert_eq!(g.data1, 0x22fb_2cd6);
        assert_eq!(g.data2, 0x0e7b);
        assert_eq!(g.data3, 0x422b);
        assert_eq!(g.data4, [0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16]);
        assert_eq!(g.to_string(), text);
        assert_eq!(Guid::parse(&text.to_uppercase()), Some(g));
        assert_eq!(Guid::from_u128(g.to_u128()), g);
        for bad in [
            "",
            "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}",
            "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e71",
            "22fb2cd6x0e7b-422b-a0c7-2fad1fd0e716",
            "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e71g",
            "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e7é",
        ] {
            assert_eq!(Guid::parse(bad), None, "{bad}");
        }
    }
}
