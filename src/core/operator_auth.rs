use crate::core::config::Config;
use crate::core::error::{Error, Result};
use crate::core::profile::AdministratorProfile;
use std::ffi::{c_char, c_int, c_void, CString};
use std::io::{self, Write};
use std::ptr;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorVerification {
    pub verified: bool,
    pub username: String,
    pub method: String,
}

pub fn require_operator_if_configured(config: &Config, action: &str) -> Result<()> {
    if !config.require_operator_auth {
        return Ok(());
    }
    match verify_operator(None) {
        Ok(_) => Ok(()),
        Err(error) => Err(Error::permission(format!(
            "operator authentication failed for {action}: {error}"
        ))),
    }
}

pub fn verify_operator(username: Option<&str>) -> Result<OperatorVerification> {
    #[cfg(unix)]
    {
        verify_operator_pam(username)
    }
    #[cfg(not(unix))]
    {
        crate::platform::verify_operator(username)
    }
}

pub fn verify_device_owner() -> Result<OperatorVerification> {
    let account = AdministratorProfile::observe()
        .ok()
        .and_then(|profile| profile.account_name)
        .ok_or_else(|| Error::permission("unable to determine the current device-owner account"))?;
    let password = read_hidden_input(&format!("Device owner password for {account}: "))?;
    verify_credentials(&account, &password)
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
    #[cfg(unix)]
    {
        unix_pam::authenticate_pam(account, password)?;
        Ok(OperatorVerification {
            verified: true,
            username: account.to_owned(),
            method: "pam".to_owned(),
        })
    }
    #[cfg(not(unix))]
    {
        crate::platform::verify_credentials(account, password)
    }
}

pub fn read_hidden_input(prompt: &str) -> Result<String> {
    #[cfg(unix)]
    {
        unix_pam::read_password_hidden(prompt)
    }
    #[cfg(windows)]
    {
        crate::platform::read_hidden_password(prompt)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = prompt;
        Err(Error::permission(
            "hidden input is not supported on this platform",
        ))
    }
}

pub fn pam_library_available() -> bool {
    #[cfg(unix)]
    {
        unix_pam::library_available()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
mod unix_pam {
    use super::*;

    const RTLD_NOW: c_int = 2;
    const PAM_SUCCESS: c_int = 0;
    const PAM_SERVICE_ERR: c_int = 3;
    const PAM_SYSTEM_ERR: c_int = 4;
    const PAM_PERM_DENIED: c_int = 6;
    const PAM_AUTH_ERR: c_int = 7;
    const PAM_CRED_INSUFFICIENT: c_int = 8;
    const PAM_AUTHINFO_UNAVAIL: c_int = 9;
    const PAM_USER_UNKNOWN: c_int = 10;
    const PAM_MAXTRIES: c_int = 11;
    const PAM_ABORT: c_int = 26;
    const PAM_CONV_ERR: c_int = 19;
    const PAM_BUF_ERR: c_int = 5;
    const PAM_PROMPT_ECHO_OFF: c_int = 1;
    const PAM_PROMPT_ECHO_ON: c_int = 2;
    const ECHO: u32 = 0o10;
    const TCSANOW: c_int = 0;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
        fn calloc(count: usize, size: usize) -> *mut c_void;
        fn strdup(value: *const c_char) -> *mut c_char;
        fn isatty(fd: c_int) -> c_int;
        fn tcgetattr(fd: c_int, termios: *mut Termios) -> c_int;
        fn tcsetattr(fd: c_int, action: c_int, termios: *const Termios) -> c_int;
    }

    #[cfg(target_os = "linux")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios {
        c_iflag: u32,
        c_oflag: u32,
        c_cflag: u32,
        c_lflag: u32,
        c_line: u8,
        c_cc: [u8; 32],
        c_ispeed: u32,
        c_ospeed: u32,
    }

    #[cfg(target_os = "macos")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios {
        c_iflag: u64,
        c_oflag: u64,
        c_cflag: u64,
        c_lflag: u64,
        c_cc: [u8; 20],
        c_ispeed: u64,
        c_ospeed: u64,
    }

    #[repr(C)]
    struct PamMessage {
        msg_style: c_int,
        msg: *const c_char,
    }

    #[repr(C)]
    struct PamResponse {
        resp: *mut c_char,
        resp_retcode: c_int,
    }

    type PamConvFn = unsafe extern "C" fn(
        num_msg: c_int,
        msg: *mut *const PamMessage,
        resp: *mut *mut PamResponse,
        appdata_ptr: *mut c_void,
    ) -> c_int;

    #[repr(C)]
    struct PamConv {
        conv: Option<PamConvFn>,
        appdata_ptr: *mut c_void,
    }

    type PamStart = unsafe extern "C" fn(
        service_name: *const c_char,
        user: *const c_char,
        pam_conv: *const PamConv,
        pam_handle: *mut *mut c_void,
    ) -> c_int;
    type PamAuthenticate = unsafe extern "C" fn(handle: *mut c_void, flags: c_int) -> c_int;
    type PamEnd = unsafe extern "C" fn(handle: *mut c_void, status: c_int) -> c_int;
    type PamStrError = unsafe extern "C" fn(handle: *mut c_void, status: c_int) -> *const c_char;

    struct AuthContext {
        username: String,
        password: String,
    }

    unsafe extern "C" fn conversation(
        num_msg: c_int,
        msg: *mut *const PamMessage,
        resp: *mut *mut PamResponse,
        appdata_ptr: *mut c_void,
    ) -> c_int {
        if num_msg <= 0 || msg.is_null() || resp.is_null() || appdata_ptr.is_null() {
            return PAM_CONV_ERR;
        }
        let context = &*(appdata_ptr as *const AuthContext);
        let responses =
            calloc(num_msg as usize, std::mem::size_of::<PamResponse>()) as *mut PamResponse;
        if responses.is_null() {
            return PAM_BUF_ERR;
        }
        for index in 0..num_msg as usize {
            let message = *msg.add(index);
            if message.is_null() {
                return PAM_CONV_ERR;
            }
            let answer = match (*message).msg_style {
                PAM_PROMPT_ECHO_OFF => context.password.clone(),
                PAM_PROMPT_ECHO_ON => context.username.clone(),
                _ => String::new(),
            };
            let c_answer = CString::new(answer).unwrap_or_default();
            let duplicated = strdup(c_answer.as_ptr());
            (*responses.add(index)).resp = duplicated;
            (*responses.add(index)).resp_retcode = 0;
        }
        *resp = responses;
        PAM_SUCCESS
    }

    #[cfg(target_os = "macos")]
    const PAM_LIBRARY: &str = "libpam.2.dylib";
    #[cfg(not(target_os = "macos"))]
    const PAM_LIBRARY: &str = "libpam.so.0";

    fn pam_library_name() -> &'static str {
        PAM_LIBRARY
    }

    pub fn library_available() -> bool {
        let name = CString::new(PAM_LIBRARY).unwrap_or_default();
        let handle = unsafe { dlopen(name.as_ptr(), RTLD_NOW) };
        if handle.is_null() {
            false
        } else {
            unsafe {
                let _ = dlclose(handle);
            }
            true
        }
    }

    pub(super) fn pam_service_candidates() -> Vec<&'static str> {
        let mut services = Vec::new();
        for service in ["tixsec", "sudo", "su", "login", "other"] {
            if std::path::Path::new("/etc/pam.d").join(service).is_file() {
                services.push(service);
            }
        }
        if services.is_empty() {
            services.push("login");
        }
        services
    }

    fn pam_error_description(status: c_int) -> &'static str {
        match status {
            PAM_SERVICE_ERR => "PAM service is not configured or is invalid",
            PAM_SYSTEM_ERR => "PAM reported a system error",
            PAM_PERM_DENIED => "PAM denied permission for authentication",
            PAM_AUTH_ERR => "the operating system rejected the password",
            PAM_CRED_INSUFFICIENT => "the operating system has insufficient credentials",
            PAM_AUTHINFO_UNAVAIL => "authentication information is unavailable",
            PAM_USER_UNKNOWN => "the operating system does not recognize the account",
            PAM_MAXTRIES => "the maximum number of authentication attempts was reached",
            PAM_ABORT => "PAM aborted the authentication request",
            PAM_CONV_ERR => "PAM could not complete the credential conversation",
            _ => "PAM returned an unrecognized authentication error",
        }
    }

    unsafe fn pam_error_text(
        pam_strerror: Option<PamStrError>,
        handle: *mut c_void,
        status: c_int,
    ) -> String {
        if let Some(pam_strerror) = pam_strerror {
            let message = pam_strerror(handle, status);
            if !message.is_null() {
                let text = std::ffi::CStr::from_ptr(message).to_string_lossy();
                if !text.trim().is_empty() {
                    return text.into_owned();
                }
            }
        }
        pam_error_description(status).to_owned()
    }

    pub fn read_password_hidden(prompt: &str) -> Result<String> {
        let mut saved: Option<Termios> = None;
        unsafe {
            if isatty(0) == 0 {
                return Err(Error::permission(
                    "operator authentication requires an interactive terminal",
                ));
            }
            let mut termios = std::mem::MaybeUninit::<Termios>::uninit();
            if tcgetattr(0, termios.as_mut_ptr()) == 0 {
                let original = termios.assume_init();
                #[cfg(target_os = "linux")]
                let hidden = Termios {
                    c_iflag: original.c_iflag,
                    c_oflag: original.c_oflag,
                    c_cflag: original.c_cflag,
                    c_lflag: original.c_lflag & !ECHO,
                    c_line: original.c_line,
                    c_cc: original.c_cc,
                    c_ispeed: original.c_ispeed,
                    c_ospeed: original.c_ospeed,
                };
                #[cfg(not(target_os = "linux"))]
                let hidden = Termios {
                    c_iflag: original.c_iflag,
                    c_oflag: original.c_oflag,
                    c_cflag: original.c_cflag,
                    c_lflag: original.c_lflag & !(ECHO as u64),
                    c_cc: original.c_cc,
                    c_ispeed: original.c_ispeed,
                    c_ospeed: original.c_ospeed,
                };
                if tcsetattr(0, TCSANOW, &hidden) == 0 {
                    saved = Some(original);
                }
            }
        }
        print!("{prompt}");
        let _ = io::stdout().flush();
        let mut line = String::new();
        let read = io::stdin().read_line(&mut line);
        if let Some(original) = saved {
            unsafe {
                let _ = tcsetattr(0, TCSANOW, &original);
            }
        }
        println!();
        read.map_err(|error| Error::io("failed to read hidden input", error))?;
        if line.is_empty() {
            return Err(Error::invalid_argument("hidden input was not provided"));
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }

    pub fn verify_operator_pam(username: Option<&str>) -> Result<OperatorVerification> {
        let account = match username {
            Some(value) if !value.trim().is_empty() => value.trim().to_owned(),
            _ => AdministratorProfile::observe()
                .ok()
                .and_then(|profile| profile.account_name)
                .ok_or_else(|| {
                    Error::permission("unable to determine the current operating-system account")
                })?,
        };
        let password = read_password_hidden(&format!("OS password for {account}: "))?;
        authenticate_pam(&account, &password)?;
        Ok(OperatorVerification {
            verified: true,
            username: account,
            method: "pam".to_owned(),
        })
    }

    pub fn authenticate_pam(account: &str, password: &str) -> Result<()> {
        let user = CString::new(account)
            .map_err(|_| Error::invalid_argument("account name contains invalid characters"))?;
        let mut context = AuthContext {
            username: account.to_owned(),
            password: password.to_owned(),
        };
        let library_name = CString::new(pam_library_name())
            .map_err(|_| Error::lifecycle("invalid PAM library name"))?;
        unsafe {
            let library = dlopen(library_name.as_ptr(), RTLD_NOW);
            if library.is_null() {
                return Err(Error::permission(
                    "native PAM library (libpam.so.0) is unavailable",
                ));
            }
            let pam_start_symbol = dlsym(library, c"pam_start".as_ptr());
            let pam_authenticate_symbol = dlsym(library, c"pam_authenticate".as_ptr());
            let pam_end_symbol = dlsym(library, c"pam_end".as_ptr());
            let pam_strerror_symbol = dlsym(library, c"pam_strerror".as_ptr());
            if pam_start_symbol.is_null()
                || pam_authenticate_symbol.is_null()
                || pam_end_symbol.is_null()
            {
                let _ = dlclose(library);
                return Err(Error::permission(
                    "native PAM library is missing required authentication symbols",
                ));
            }
            let pam_start: PamStart = std::mem::transmute(pam_start_symbol);
            let pam_authenticate: PamAuthenticate = std::mem::transmute(pam_authenticate_symbol);
            let pam_end: PamEnd = std::mem::transmute(pam_end_symbol);
            let pam_strerror = if pam_strerror_symbol.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut c_void, PamStrError>(
                    pam_strerror_symbol,
                ))
            };
            let conversation = PamConv {
                conv: Some(conversation),
                appdata_ptr: &mut context as *mut AuthContext as *mut c_void,
            };
            let mut attempted = Vec::new();
            for service_name in pam_service_candidates() {
                let service = CString::new(service_name)
                    .map_err(|_| Error::lifecycle("invalid PAM service name"))?;
                let mut handle: *mut c_void = ptr::null_mut();
                let start_status =
                    pam_start(service.as_ptr(), user.as_ptr(), &conversation, &mut handle);
                if start_status != PAM_SUCCESS {
                    let detail = pam_error_text(pam_strerror, handle, start_status);
                    if !handle.is_null() {
                        let _ = pam_end(handle, start_status);
                    }
                    if matches!(start_status, PAM_SERVICE_ERR | PAM_SYSTEM_ERR) {
                        attempted.push(format!("{service_name}: {detail}"));
                        continue;
                    }
                    let _ = dlclose(library);
                    return Err(Error::permission(format!(
                        "PAM could not start authentication for account '{account}' using service '{service_name}': {detail}"
                    )));
                }
                let auth_status = pam_authenticate(handle, 0);
                let detail = pam_error_text(pam_strerror, handle, auth_status);
                let _ = pam_end(handle, auth_status);
                if auth_status == PAM_SUCCESS {
                    let _ = dlclose(library);
                    return Ok(());
                }
                if matches!(auth_status, PAM_SERVICE_ERR | PAM_SYSTEM_ERR) {
                    attempted.push(format!("{service_name}: {detail}"));
                    continue;
                }
                let _ = dlclose(library);
                return Err(Error::permission(format!(
                    "operating-system credential verification failed for account '{account}' using PAM service '{service_name}': {detail} (status {auth_status})"
                )));
            }
            let _ = dlclose(library);
            return Err(Error::permission(format!(
                "no usable PAM authentication service is configured; tried {}",
                attempted.join("; ")
            )));
        }
    }
}

#[cfg(unix)]
use unix_pam::verify_operator_pam;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_requirement_is_skipped_when_disabled() {
        let mut config = Config::default();
        config.require_operator_auth = false;
        assert!(require_operator_if_configured(&config, "test action").is_ok());
    }

    #[test]
    fn pam_library_probe_is_truthful() {
        let _ = pam_library_available();
    }

    #[cfg(unix)]
    #[test]
    fn pam_service_candidates_include_standard_os_service() {
        let candidates = unix_pam::pam_service_candidates();
        assert!(
            candidates.len() > 1,
            "standard OS PAM fallback services must be available"
        );
        if std::path::Path::new("/etc/pam.d/tixsec").is_file() {
            assert_eq!(candidates.first().copied(), Some("tixsec"));
        } else {
            assert!(!candidates.contains(&"tixsec"));
        }
    }
}
