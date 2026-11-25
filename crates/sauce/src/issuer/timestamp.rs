use std::{
    num::NonZeroU16,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use super::RequestError;
use crate::format::Date;

const DAY_SECONDS: u64 = 86_400;

/// A provider timestamp can hold any text, so it is parsed, never trusted.
#[derive(Deserialize, Serialize)]
#[serde(transparent)]
pub struct Timestamp(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixSecond(u64);

impl From<UnixSecond> for Timestamp {
    fn from(second: UnixSecond) -> Self {
        let date =
            Date::from_unix(second.0).expect("a `UnixSecond` is no later than the year 9999");
        let time = second.0 % DAY_SECONDS;
        Self(format!(
            "{date}T{:02}:{:02}:{:02}Z",
            time / 3600,
            time / 60 % 60,
            time % 60
        ))
    }
}

impl Timestamp {
    pub fn later(host: &str, days: NonZeroU16) -> Result<Self, RequestError> {
        UnixSecond::later(host, days).map(Self::from)
    }

    pub fn date(&self) -> Option<Date> {
        self.0.split('T').next()?.parse().ok()
    }
}

impl UnixSecond {
    pub fn later(host: &str, days: NonZeroU16) -> Result<Self, RequestError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after 1970")
            .as_secs();
        Self(now).after(days).ok_or(RequestError::Days {
            host: host.to_owned(),
            days: days.get(),
        })
    }

    pub fn millis(self) -> u64 {
        self.0 * 1000
    }

    fn after(self, days: NonZeroU16) -> Option<Self> {
        let end = self.0 + u64::from(days.get()) * DAY_SECONDS;
        Date::from_unix(end).map(|_| Self(end))
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use crate::format::Date;

    use super::{Timestamp, UnixSecond};

    const LAST_SECOND: u64 = 253_402_300_799;

    fn days(days: u16) -> NonZeroU16 {
        NonZeroU16::new(days).unwrap()
    }

    fn after(now: u64, days: NonZeroU16) -> Option<String> {
        UnixSecond(now)
            .after(days)
            .map(|second| Timestamp::from(second).0)
    }

    #[test]
    fn a_timestamp_of_later_is_to_the_second_and_its_date_is_the_day() {
        let timestamp = Timestamp::later("example.test", days(90)).unwrap();

        assert_eq!(timestamp.0.len(), "2027-02-22T18:30:00Z".len());
        assert!(timestamp.0.ends_with('Z'), "{}", timestamp.0);
        assert_eq!(timestamp.date(), Date::today().after(90));
    }

    #[test]
    fn the_longest_days_end_in_a_date_with_no_narrowing_of_the_clock() {
        assert_eq!(
            after(1_795_000_000, days(u16::MAX)).as_deref(),
            Some("2206-04-24T11:06:40Z")
        );
        assert_eq!(after(0, days(1)).as_deref(), Some("1970-01-02T00:00:00Z"));
    }

    #[test]
    fn a_day_after_the_year_9999_is_none_and_not_a_panic() {
        assert_eq!(
            after(LAST_SECOND - 86_400, days(1)).as_deref(),
            Some("9999-12-31T23:59:59Z")
        );
        assert_eq!(after(LAST_SECOND, days(1)), None);
        assert_eq!(after(u64::from(u32::MAX) * 100, days(u16::MAX)), None);
    }

    #[test]
    fn the_date_is_what_comes_before_the_t() {
        assert_eq!(
            Timestamp(String::from("2027-02-22T18:30:00.123Z")).date(),
            Some("2027-02-22".parse().unwrap())
        );
        assert_eq!(Timestamp(String::from("someday")).date(), None);
    }
}
