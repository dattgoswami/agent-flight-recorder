//! RFC 3339 timestamp helpers. All recorder-produced timestamps are UTC with
//! exactly millisecond precision and a literal `Z` suffix.

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::OffsetDateTime;

const MILLIS_Z: &[time::format_description::BorrowedFormatItem<'static>] = format_description!(
    "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
);

/// Current UTC time as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn now_rfc3339_millis() -> String {
    OffsetDateTime::now_utc()
        .format(&MILLIS_Z)
        .expect("formatting UTC now cannot fail")
}

/// Parse any RFC 3339 timestamp (arbitrary sub-second precision, any offset).
pub fn parse_rfc3339(s: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(s, &Rfc3339)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_roundtrips() {
        let s = now_rfc3339_millis();
        assert!(s.ends_with('Z'));
        assert_eq!(s.len(), 24, "fixed-width millis form: {s}");
        parse_rfc3339(&s).unwrap();
    }

    #[test]
    fn parses_offsets_and_precisions() {
        parse_rfc3339("2026-07-11T03:47:12.412Z").unwrap();
        parse_rfc3339("2026-07-11T03:47:12Z").unwrap();
        parse_rfc3339("2026-07-11T03:47:12.412345678+02:00").unwrap();
        assert!(parse_rfc3339("not a time").is_err());
    }
}
