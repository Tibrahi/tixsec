use std::fs;

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;

extern "C" {
    #[link_name = "clock_gettime"]
    fn libc_clock_gettime(clock_id: i32, time: *mut Timespec) -> i32;
}

fn clock_seconds(clock_id: i32) -> Option<u64> {
    let mut value = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let result = unsafe { libc_clock_gettime(clock_id, &mut value as *mut Timespec) };
    if result == 0 && value.tv_sec >= 0 {
        Some(value.tv_sec as u64)
    } else {
        None
    }
}

pub fn monotonic_seconds() -> Option<u64> {
    clock_seconds(CLOCK_MONOTONIC)
}

pub fn boottime_seconds() -> Option<u64> {
    clock_seconds(CLOCK_BOOTTIME)
}

pub fn suspend_gap_seconds(
    previous_monotonic: u64,
    previous_boottime: u64,
    current_monotonic: u64,
    current_boottime: u64,
) -> u64 {
    let monotonic_delta = current_monotonic.saturating_sub(previous_monotonic);
    let boottime_delta = current_boottime.saturating_sub(previous_boottime);
    boottime_delta.saturating_sub(monotonic_delta)
}

pub fn session_locked() -> Option<bool> {
    let entries = fs::read_dir("/run/systemd/sessions").ok()?;
    let mut readable = 0usize;
    let mut locked = false;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        readable += 1;
        if text
            .lines()
            .any(|line| line.trim() == "LOCKED=1" || line.trim() == "LOCKED=yes")
        {
            locked = true;
        }
    }
    if readable == 0 {
        None
    } else {
        Some(locked)
    }
}

pub fn boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspend_gap_is_boottime_minus_monotonic_delta() {
        assert_eq!(suspend_gap_seconds(100, 100, 110, 410), 300);
        assert_eq!(suspend_gap_seconds(100, 100, 110, 110), 0);
    }

    #[test]
    fn clocks_are_available_on_linux() {
        assert!(monotonic_seconds().is_some());
        assert!(boottime_seconds().is_some());
    }
}
