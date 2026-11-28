//! Conversions and slices that cannot wrap or panic. Cargo.toml turns on the cast, slice and
//! `expect` lints; an `as` between integer widths or a `text[a..b]` is refused, and these
//! are what the code uses instead.

use std::{slice::SliceIndex, time::Duration};

/// An unsigned count as SQLite's integer, saturating: a limit, a length, seconds since 1970.
pub(crate) fn i64_of<T: TryInto<i64>>(value: T) -> i64 {
    value.try_into().unwrap_or(i64::MAX)
}

/// A stored or computed signed number as a count; a negative one is zero, not 2^64 minus it.
pub(crate) fn u64_of(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

pub(crate) fn usize_of<T: TryInto<usize>>(value: T) -> usize {
    value.try_into().unwrap_or(usize::MAX)
}

pub(crate) fn micros(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
}

/// `text[range]`, or the empty string when the range is out of bounds or splits a character.
pub(crate) fn part<I: SliceIndex<str, Output = str>>(text: &str, range: I) -> &str {
    text.get(range).unwrap_or("")
}

/// The first `digits` hex digits of a digest or UUID.
pub(crate) fn hex_prefix(value: impl std::fmt::LowerHex, digits: usize) -> String {
    format!("{value:x}").chars().take(digits).collect()
}

/// A pattern written in the source. One that does not compile is a programming error, and
/// `every_static_pattern_compiles` in each module that has them forces them all.
#[allow(clippy::expect_used)]
pub(crate) fn pattern(source: &'static str) -> regex::Regex {
    regex::Regex::new(source).expect("static regex")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_saturate_instead_of_wrapping() {
        assert_eq!(i64_of(u64::MAX), i64::MAX);
        assert_eq!(i64_of(7usize), 7);
        assert_eq!(u64_of(-1), 0);
        assert_eq!(u64_of(9), 9);
        assert_eq!(usize_of(3u64), 3);
        assert_eq!(micros(Duration::MAX), u64::MAX);
    }

    #[test]
    fn part_never_panics_on_a_bad_range() {
        assert_eq!(part("héllo", 0..1), "h");
        assert_eq!(part("héllo", 0..2), ""); // inside the two-byte é
        assert_eq!(part("abc", 2..9), "");
        assert_eq!(part("abc", 1..), "bc");
    }

    #[test]
    fn hex_prefix_is_the_leading_digits() {
        assert_eq!(hex_prefix(0xabcdef_u32, 4), "abcd");
        assert_eq!(hex_prefix(0xab_u8, 9), "ab");
    }
}
