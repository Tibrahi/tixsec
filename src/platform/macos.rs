use crate::core::error::{Error, Result};
use crate::platform::PlatformCapability;
use std::ffi::{c_char, c_int, c_void};
use std::ptr;

const CTL_KERN: c_int = 1;
const KERN_PROC: c_int = 14;
const KERN_PROC_ALL: c_int = 0;
const PROC_ALL_PIDS: u32 = 1;

#[link(name = "System")]
extern "C" {
    fn sysctlbyname(
        name: *const c_char,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *mut c_void,
        newlen: usize,
    ) -> c_int;
    fn sysctl(
        name: *const c_int,
        namelen: u32,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *mut c_void,
        newlen: usize,
    ) -> c_int;
    fn gethostname(name: *mut c_char, len: usize) -> c_int;
}

#[link(name = "proc")]
extern "C" {
    fn proc_listpids(kind: u32, typeinfo: u32, buffer: *mut c_void, buffersize: c_int) -> c_int;
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let key = std::ffi::CString::new(name).ok()?;
    let mut value: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    let result = unsafe {
        sysctlbyname(
            key.as_ptr(),
            &mut value as *mut u64 as *mut c_void,
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if result == 0 {
        Some(value)
    } else {
        None
    }
}

pub fn machine_memory_bytes() -> Option<u64> {
    sysctl_u64("hw.memsize")
}

pub fn hostname() -> Option<String> {
    let mut buffer = [0i8; 256];
    let result = unsafe { gethostname(buffer.as_mut_ptr(), buffer.len()) };
    if result != 0 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr() as *const u8, buffer.len()) };
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8(bytes[..end].to_vec()).ok()
}

pub fn process_count() -> Option<usize> {
    let needed = unsafe { proc_listpids(PROC_ALL_PIDS, 0, ptr::null_mut(), 0) };
    if needed <= 0 {
        return None;
    }
    let capacity = (needed as usize / std::mem::size_of::<i32>()) + 16;
    let mut pids = vec![0i32; capacity];
    let written = unsafe {
        proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr() as *mut c_void,
            (pids.len() * std::mem::size_of::<i32>()) as c_int,
        )
    };
    if written <= 0 {
        return None;
    }
    let count = (written as usize / std::mem::size_of::<i32>()).saturating_sub(1);
    Some(count)
}

pub fn process_table_size() -> Option<usize> {
    let mib = [CTL_KERN, KERN_PROC, KERN_PROC_ALL];
    let mut size = 0usize;
    let result = unsafe {
        sysctl(
            mib.as_ptr(),
            mib.len() as u32,
            ptr::null_mut(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if result == 0 {
        Some(size)
    } else {
        None
    }
}

pub fn startup_roots() -> Vec<String> {
    vec![
        "/Library/LaunchDaemons".to_owned(),
        "/Library/LaunchAgents".to_owned(),
        "/System/Library/LaunchDaemons".to_owned(),
        "/System/Library/LaunchAgents".to_owned(),
    ]
}

pub fn launchd_plist(binary_path: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>com.tixsec.sentinel</string>\n  <key>ProgramArguments</key>\n  <array><string>{binary_path}</string><string>sentinel</string><string>run</string></array>\n  <key>EnvironmentVariables</key><dict><key>TIXSEC_STATE_DIR</key><string>/var/lib/tixsec</string></dict>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n  <key>StandardErrorPath</key><string>/var/log/tixsec-sentinel.err</string>\n</dict>\n</plist>\n"
    )
}

pub fn install_service() -> Result<()> {
    let plist_path = "/Library/LaunchDaemons/com.tixsec.sentinel.plist";
    let binary = std::env::current_exe()
        .map_err(|error| Error::io("failed to resolve the TIXSEC binary path", error))?;
    let contents = launchd_plist(&binary.to_string_lossy());
    std::fs::write(plist_path, contents).map_err(|error| {
        Error::permission(format!(
            "writing {plist_path} requires administrator permission (run with sudo): {error}"
        ))
    })?;
    println!("launchd plist written to {plist_path}.");
    println!("Load it with: sudo launchctl bootstrap system {plist_path}");
    Ok(())
}

pub fn capabilities() -> Vec<PlatformCapability> {
    vec![
        PlatformCapability {
            name: "identity",
            native_interface: "gethostname, getpwuid (wiring pending)",
            available: false,
        },
        PlatformCapability {
            name: "memory",
            native_interface: "sysctlbyname(hw.memsize)",
            available: true,
        },
        PlatformCapability {
            name: "process-monitoring",
            native_interface: "libproc proc_listpids / sysctl KERN_PROC_ALL",
            available: true,
        },
        PlatformCapability {
            name: "service",
            native_interface: "launchd plist generation",
            available: true,
        },
        PlatformCapability {
            name: "operator-authentication",
            native_interface: "PAM (libpam.2.dylib)",
            available: crate::core::operator_auth::pam_library_available(),
        },
        PlatformCapability {
            name: "file-monitoring",
            native_interface: "FSEvents (wiring pending)",
            available: false,
        },
        PlatformCapability {
            name: "network-monitoring",
            native_interface: "sysctl NET_RT_IFLIST2 (wiring pending)",
            available: false,
        },
        PlatformCapability {
            name: "gui",
            native_interface: "Cocoa/CoreGraphics dashboard (compile-verified)",
            available: true,
        },
    ]
}
