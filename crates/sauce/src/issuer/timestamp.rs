//! The timestamps that providers take and give, such as `2027-02-22T18:30:00Z`.

use std::{
    num::NonZeroU16,
    time::{SystemTime, UNIX_EPOCH},
};

use sauce::format::Date;

use super::RequestError;

/// The seconds of one day, for the time of day of a timestamp.
const DAY_SECONDS: u64 = 86_400;

/// The timestamp `days` days from now, to the second, in UTC.
pub fn later(host: &str, days: NonZeroU16) -> Result<String, RequestError> {
    end(host, days).map(timestamp)
}

/// The second `days` days from now, after 1970-01-01 00:00:00 UTC.
///
/// `describe` refuses a `days` that ends after the year 9999, so this fails only for a clock that moved since then.
pub fn end(host: &str, days: NonZeroU16) -> Result<u64, RequestError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs();
    after(now, days).ok_or(RequestError::Days {
        host: host.to_owned(),
        days: days.get(),
    })
}

/// The date of a timestamp, which is what comes before its `T`.
pub fn date(timestamp: &str) -> Option<Date> {
    timestamp.split('T').next()?.parse().ok()
}

/// The second `days` days after the second `now` after 1970-01-01 00:00:00 UTC, or `None` past the year 9999, which a fact cannot write.
fn after(now: u64, days: NonZeroU16) -> Option<u64> {
    let end = now + u64::from(days.get()) * DAY_SECONDS;
    Date::from_unix(end).map(|_| end)
}

/// The timestamp of `second` after 1970-01-01 00:00:00 UTC, which [`after`] gave.
fn timestamp(second: u64) -> String {
    let date = Date::from_unix(second).expect("`after` gives a second up to the year 9999");
    let time = second % DAY_SECONDS;
    format!(
        "{date}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use sauce::format::Date;

    use super::{after, date, later, timestamp};

    /// 9999-12-31T23:59:59 UTC, the last second that a fact can write.
    const LAST_SECOND: u64 = 253_402_300_799;

    fn days(days: u16) -> NonZeroU16 {
        NonZeroU16::new(days).unwrap()
    }

    #[test]
    fn a_timestamp_of_later_is_to_the_second_and_its_date_is_the_day() {
        let timestamp = later("example.test", days(90)).unwrap();

        assert_eq!(timestamp.len(), "2027-02-22T18:30:00Z".len());
        assert!(timestamp.ends_with('Z'), "{timestamp}");
        assert_eq!(date(&timestamp), Date::today().after(90));
    }

    #[test]
    fn the_longest_days_end_in_a_date_with_no_narrowing_of_the_clock() {
        assert_eq!(
            after(1_795_000_000, days(u16::MAX))
                .map(timestamp)
                .as_deref(),
            Some("2206-04-24T11:06:40Z")
        );
        assert_eq!(
            after(0, days(1)).map(timestamp).as_deref(),
            Some("1970-01-02T00:00:00Z")
        );
    }

    #[test]
    fn a_day_after_the_year_9999_is_none_and_not_a_panic() {
        assert_eq!(
            after(LAST_SECOND - 86_400, days(1))
                .map(timestamp)
                .as_deref(),
            Some("9999-12-31T23:59:59Z")
        );
        assert_eq!(after(LAST_SECOND, days(1)), None);
        assert_eq!(after(u64::from(u32::MAX) * 100, days(u16::MAX)), None);
    }

    #[test]
    fn the_date_is_what_comes_before_the_t() {
        assert_eq!(
            date("2027-02-22T18:30:00.123Z"),
            Some("2027-02-22".parse().unwrap())
        );
        assert_eq!(date("someday"), None);
    }
}
