//! Immutable, synthetic read model. No account, transport or filesystem dependency.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    None,
    /// ISO local date, in days since 1970-01-01; never convert through a device zone.
    AllDay(i32),
    /// Absolute UTC seconds since 1970-01-01, rendered in the viewing device's zone.
    Instant(i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reminder {
    pub title_key: u8,
    pub list: u8,
    pub completed: bool,
    pub due: Due,
}

pub const LIST_GROUPS: [u8; 3] = [0, 0, 1];
pub const SAMPLE: [Reminder; 5] = [
    Reminder {
        title_key: 0,
        list: 0,
        completed: false,
        due: Due::AllDay(20_512),
    },
    Reminder {
        title_key: 1,
        list: 1,
        completed: true,
        due: Due::None,
    },
    Reminder {
        title_key: 2,
        list: 2,
        completed: false,
        due: Due::Instant(1_793_511_000),
    },
    Reminder {
        title_key: 3,
        list: 2,
        completed: false,
        due: Due::Instant(1_793_514_600),
    },
    Reminder {
        title_key: 4,
        list: 0,
        completed: false,
        due: Due::None,
    },
];

/// Fixed numeric schema: presentation keys identify local Android string resources only.
pub fn value(row: usize, field: i32) -> Option<i64> {
    let r = SAMPLE.get(row)?;
    match field {
        0 => Some(i64::from(r.title_key)),
        1 => Some(i64::from(r.list)),
        2 => Some(i64::from(*LIST_GROUPS.get(usize::from(r.list))?)),
        3 => Some(i64::from(r.completed)),
        4 => Some(match r.due {
            Due::None => 0,
            Due::AllDay(_) => 1,
            Due::Instant(_) => 2,
        }),
        5 => Some(match r.due {
            Due::None => 0,
            Due::AllDay(d) => i64::from(d),
            Due::Instant(t) => t,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_membership_are_consistent() {
        for (i, r) in SAMPLE.iter().enumerate() {
            assert_eq!(usize::from(r.title_key), i);
            assert!(usize::from(r.list) < LIST_GROUPS.len());
            assert!(value(i, 2).is_some());
        }
    }

    #[test]
    fn invalid_coordinates_return_no_data() {
        assert_eq!(value(usize::MAX, 0), None);
        assert_eq!(value(0, -1), None);
        assert_eq!(value(0, 6), None);
    }

    #[test]
    fn date_only_undated_and_instants_stay_distinct() {
        assert_eq!((value(0, 4), value(0, 5)), (Some(1), Some(20_512)));
        assert_eq!((value(1, 4), value(1, 3)), (Some(0), Some(1)));
        assert_eq!(value(2, 4), Some(2));
        assert_eq!(value(3, 5).zip(value(2, 5)).map(|(b, a)| b - a), Some(3600));
    }
}
