use crate::core::error::{Error, Result};
use crate::core::operator_auth::OperatorVerification;
use crate::platform::PlatformCapability;
use std::ffi::c_void;
use std::ptr;

type Handle = *mut c_void;
type Bool = i32;
type Dword = u32;
type WidePtr = *const u16;

const LOGON32_LOGON_INTERACTIVE: Dword = 2;
const LOGON32_PROVIDER_DEFAULT: Dword = 0;
const STD_INPUT_HANDLE: Dword = (-10i32) as Dword;
const ENABLE_ECHO_INPUT: Dword = 0x0004;
const SC_MANAGER_ALL_ACCESS: Dword = 0xF003F;
const SERVICE_ALL_ACCESS: Dword = 0xF01FF;
const SERVICE_WIN32_OWN_PROCESS: Dword = 0x00000010;
const SERVICE_AUTO_START: Dword = 0x00000002;
const SERVICE_ERROR_NORMAL: Dword = 0x00000001;

#[repr(C)]
struct MemoryStatusEx {
    length: Dword,
    memory_load: Dword,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetComputerNameW(buffer: *mut u16, size: *mut Dword) -> Bool;
    fn GetUserNameW(buffer: *mut u16, size: *mut Dword) -> Bool;
    fn GlobalMemoryStatusEx(buffer: *mut MemoryStatusEx) -> Bool;
    fn GetStdHandle(handle_type: Dword) -> Handle;
    fn GetConsoleMode(handle: Handle, mode: *mut Dword) -> Bool;
    fn SetConsoleMode(handle: Handle, mode: Dword) -> Bool;
    fn ReadConsoleW(
        handle: Handle,
        buffer: *mut u16,
        length: Dword,
        read: *mut Dword,
        reserved: *mut c_void,
    ) -> Bool;
    fn CloseHandle(handle: Handle) -> Bool;
    fn GetLastError() -> Dword;
}

#[link(name = "advapi32")]
extern "system" {
    fn LogonUserW(
        username: WidePtr,
        domain: WidePtr,
        password: WidePtr,
        logon_type: Dword,
        logon_provider: Dword,
        token: *mut Handle,
    ) -> Bool;
    fn OpenSCManagerW(machine: WidePtr, database: WidePtr, access: Dword) -> Handle;
    fn CreateServiceW(
        manager: Handle,
        service_name: WidePtr,
        display_name: WidePtr,
        access: Dword,
        service_type: Dword,
        start_type: Dword,
        error_control: Dword,
        binary_path: WidePtr,
        load_order_group: WidePtr,
        tag_id: *mut Dword,
        dependencies: WidePtr,
        service_start_name: WidePtr,
        password: WidePtr,
    ) -> Handle;
    fn StartServiceW(service: Handle, arguments_count: Dword, arguments: WidePtr) -> Bool;
    fn CloseServiceHandle(handle: Handle) -> Bool;
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn computer_name() -> Option<String> {
    let mut buffer = [0u16; 256];
    let mut size = buffer.len() as Dword;
    let ok = unsafe { GetComputerNameW(buffer.as_mut_ptr(), &mut size) };
    if ok == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..size as usize]))
}

trait AsMutPtr {
    fn as_mut_ptr(&mut self) -> *mut u16;
}

impl AsMutPtr for [u16; 256] {
    fn as_mut_ptr(&mut self) -> *mut u16 {
        self.as_mut_slice().as_mut_ptr()
    }
}

pub fn current_username() -> Option<String> {
    let mut buffer = [0u16; 256];
    let mut size = buffer.len() as Dword;
    let ok = unsafe { GetUserNameW(buffer.as_mut_ptr(), &mut size) };
    if ok == 0 || size == 0 {
        return None;
    }
    let length = (size as usize).saturating_sub(1);
    Some(String::from_utf16_lossy(&buffer[..length]))
}

pub fn memory_status() -> Option<(u64, u64)> {
    let mut status = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as Dword,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        None
    } else {
        Some((status.total_phys, status.avail_phys))
    }
}

pub fn read_hidden_password(prompt: &str) -> Result<String> {
    use std::io::{self, Write};
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() {
        return Err(Error::permission(
            "operator authentication requires an interactive console",
        ));
    }
    let mut mode = 0u32;
    let mode_ok = unsafe { GetConsoleMode(handle, &mut mode) } != 0;
    if mode_ok {
        unsafe {
            let _ = SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT);
        }
    }
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut buffer = [0u16; 256];
    let mut read = 0u32;
    let ok = unsafe {
        ReadConsoleW(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as Dword,
            &mut read,
            ptr::null_mut(),
        )
    };
    if mode_ok {
        unsafe {
            let _ = SetConsoleMode(handle, mode);
        }
    }
    println!();
    if ok == 0 || read == 0 {
        return Err(Error::permission("hidden input was not provided"));
    }
    let length = (read as usize).saturating_sub(2);
    Ok(String::from_utf16_lossy(&buffer[..length])
        .trim_end_matches(['\r', '\n'])
        .to_owned())
}

pub fn verify_credentials(username: &str, password: &str) -> Result<OperatorVerification> {
    let account = username.trim();
    if account.is_empty() {
        return Err(Error::invalid_argument(
            "operating-system username is required",
        ));
    }
    if password.is_empty() {
        return Err(Error::invalid_argument(
            "operating-system password is required",
        ));
    }
    let user_wide = wide(account);
    let password_wide = wide(password);
    let mut token: Handle = ptr::null_mut();
    let ok = unsafe {
        LogonUserW(
            user_wide.as_ptr(),
            ptr::null(),
            password_wide.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    if ok == 0 {
        return Err(Error::permission("Windows credential verification failed"));
    }
    if !token.is_null() {
        unsafe {
            let _ = CloseHandle(token);
        }
    }
    Ok(OperatorVerification {
        verified: true,
        username: account.to_owned(),
        method: "LogonUserW".to_owned(),
    })
}

pub fn verify_operator(username: Option<&str>) -> Result<OperatorVerification> {
    let account = match username {
        Some(value) if !value.trim().is_empty() => value.trim().to_owned(),
        _ => current_username()
            .ok_or_else(|| Error::permission("unable to determine the current Windows account"))?,
    };
    let password = read_hidden_password(&format!("Windows password for {account}: "))?;
    verify_credentials(&account, &password)
}

pub fn install_service() -> Result<()> {
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if manager.is_null() {
        return Err(Error::permission(
            "Windows service installation requires an elevated PowerShell session",
        ));
    }
    let binary = std::env::current_exe()
        .map_err(|error| Error::io("failed to resolve the TIXSEC binary path", error))?;
    let command = format!("\"{}\" sentinel run", binary.display());
    let service_name = wide("TixSecSentinel");
    let display_name = wide("TIXSEC SENTINEL Background Security Engine");
    let binary_wide = wide(&command);
    let service = unsafe {
        CreateServiceW(
            manager,
            service_name.as_ptr(),
            display_name.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            binary_wide.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    if service.is_null() {
        let code = unsafe { GetLastError() };
        unsafe {
            let _ = CloseServiceHandle(manager);
        }
        return Err(Error::lifecycle(format!(
            "CreateServiceW failed with Windows error {code}"
        )));
    }
    let started = unsafe { StartServiceW(service, 0, ptr::null()) };
    unsafe {
        let _ = CloseServiceHandle(service);
        let _ = CloseServiceHandle(manager);
    }
    if started == 0 {
        return Err(Error::lifecycle(
            "TIXSEC service was created but StartServiceW did not confirm startup",
        ));
    }
    Ok(())
}

pub fn capabilities() -> Vec<PlatformCapability> {
    vec![
        PlatformCapability {
            name: "identity",
            native_interface: "GetComputerNameW, GetUserNameW",
            available: true,
        },
        PlatformCapability {
            name: "memory",
            native_interface: "GlobalMemoryStatusEx",
            available: true,
        },
        PlatformCapability {
            name: "operator-authentication",
            native_interface: "LogonUserW",
            available: true,
        },
        PlatformCapability {
            name: "service",
            native_interface: "Win32 Service Control Manager",
            available: true,
        },
        PlatformCapability {
            name: "file-monitoring",
            native_interface: "ReadDirectoryChangesW (wiring pending)",
            available: false,
        },
        PlatformCapability {
            name: "process-monitoring",
            native_interface: "CreateToolhelp32Snapshot (wiring pending)",
            available: false,
        },
        PlatformCapability {
            name: "network-monitoring",
            native_interface: "GetExtendedTcpTable (wiring pending)",
            available: false,
        },
        PlatformCapability {
            name: "gui",
            native_interface: "Win32 GDI dashboard (compile-verified)",
            available: true,
        },
    ]
}
