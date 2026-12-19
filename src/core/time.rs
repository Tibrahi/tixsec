#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub offset_minutes: Option<i32>,
}

pub fn local_time(seconds: u64) -> Option<LocalTime> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        return unix::local_time(seconds);
    }
    #[cfg(target_os = "windows")]
    {
        return windows::local_time(seconds);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = seconds;
        None
    }
}

pub fn format_local_time(seconds: u64) -> String {
    match local_time(seconds) {
        Some(time) => format!("{:02}:{:02}:{:02}", time.hour, time.minute, time.second),
        None => format_utc_time(seconds),
    }
}

pub fn format_local_datetime(seconds: u64) -> String {
    match local_time(seconds) {
        Some(time) => {
            let zone = time
                .offset_minutes
                .map(format_offset)
                .unwrap_or_else(|| "local".to_owned());
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {}",
                time.year, time.month, time.day, time.hour, time.minute, time.second, zone
            )
        }
        None => format_utc_datetime(seconds),
    }
}

pub fn format_utc_time(seconds: u64) -> String {
    let remainder = seconds % 86_400;
    format!(
        "{:02}:{:02}:{:02} UTC",
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

pub fn format_utc_datetime(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        remainder / 3600,
        (remainder % 3600) / 60,
        remainder % 60
    )
}

fn format_offset(minutes: i32) -> String {
    if minutes == 0 {
        return "UTC".to_owned();
    }
    let sign = if minutes < 0 { '-' } else { '+' };
    let absolute = minutes.abs();
    format!("UTC{sign}{:02}:{:02}", absolute / 60, absolute % 60)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix {
    use super::LocalTime;
    use std::os::raw::{c_char, c_int, c_long};

    #[repr(C)]
    struct Tm {
        tm_sec: c_int,
        tm_min: c_int,
        tm_hour: c_int,
        tm_mday: c_int,
        tm_mon: c_int,
        tm_year: c_int,
        tm_wday: c_int,
        tm_yday: c_int,
        tm_isdst: c_int,
        tm_gmtoff: c_long,
        tm_zone: *const c_char,
    }

    extern "C" {
        fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    }

    pub fn local_time(seconds: u64) -> Option<LocalTime> {
        let time = seconds as i64;
        let mut tm = std::mem::MaybeUninit::<Tm>::zeroed();
        let result = unsafe { localtime_r(&time, tm.as_mut_ptr()) };
        if result.is_null() {
            return None;
        }
        let tm = unsafe { tm.assume_init() };
        Some(LocalTime {
            year: tm.tm_year + 1900,
            month: tm.tm_mon as u32 + 1,
            day: tm.tm_mday as u32,
            hour: tm.tm_hour as u32,
            minute: tm.tm_min as u32,
            second: tm.tm_sec as u32,
            offset_minutes: Some((tm.tm_gmtoff / 60) as i32),
        })
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::LocalTime;
    use std::ffi::c_void;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    extern "system" {
        fn FileTimeToSystemTime(file_time: *const FileTime, system_time: *mut SystemTime) -> i32;
        fn SystemTimeToTzSpecificLocalTime(
            time_zone: *const c_void,
            universal_time: *const SystemTime,
            local_time: *mut SystemTime,
        ) -> i32;
    }

    pub fn local_time(seconds: u64) -> Option<LocalTime> {
        let intervals = seconds
            .checked_add(11_644_473_600)?
            .checked_mul(10_000_000)?;
        let file_time = FileTime {
            low: intervals as u32,
            high: (intervals >> 32) as u32,
        };
        let mut utc = SystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        let mut local = SystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        unsafe {
            if FileTimeToSystemTime(&file_time, &mut utc) == 0 {
                return None;
            }
            if SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0 {
                return None;
            }
        }
        Some(LocalTime {
            year: local.year as i32,
            month: local.month as u32,
            day: local.day as u32,
            hour: local.hour as u32,
            minute: local.minute as u32,
            second: local.second as u32,
            offset_minutes: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn utc_formatting_is_stable() {
        assert_eq!(format_utc_datetime(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            format_utc_datetime(1_797_557_214),
            "2026-12-18 01:26:54 UTC"
        );
        assert_eq!(format_utc_time(0), "00:00:00 UTC");
    }

    #[test]
    fn local_formatting_returns_clock_values() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        let time = format_local_time(now);
        assert_eq!(time.len(), 8);
        assert!(time.contains(':'));
    }
}
