use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::SandboxError;

const MAX_SECRET_LINE_BYTES: usize = 64 * 1024;
const SINGLE_KEY_POLL_MS: libc::c_int = 100;

static SECRET_SIGINT_FLAG: AtomicBool = AtomicBool::new(false);
static SECRET_PROMPT_LOCK: Mutex<()> = Mutex::new(());

extern "C" fn secret_sigint_handler(_sig: libc::c_int) {
    SECRET_SIGINT_FLAG.store(true, Ordering::Release);
}

/// Returns `true` if stdin is connected to a terminal.
pub fn is_tty_stdin() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

/// Returns `true` if stdout is connected to a terminal.
pub fn is_tty_stdout() -> bool {
    unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 }
}

/// Queries the stdout terminal size `(cols, rows)` via `TIOCGWINSZ`, returning `None`
/// if stdout is not a TTY or reports a zero dimension.
pub fn terminal_size() -> Option<(u16, u16)> {
    if !is_tty_stdout() {
        return None;
    }
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some((ws.ws_col, ws.ws_row))
    } else {
        None
    }
}

/// RAII guard restoring saved `termios` settings on drop.
pub struct TermiosGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

impl TermiosGuard {
    /// Saves `termios` for `fd` and applies `mutate` via `tcsetattr(TCSANOW)`.
    pub fn apply<F>(fd: libc::c_int, mutate: F) -> Result<Self, SandboxError>
    where
        F: FnOnce(&mut libc::termios),
    {
        let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } != 0 {
            return Err(SandboxError::Io(format!(
                "tcgetattr failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let orig = unsafe { orig.assume_init() };
        let mut next = orig;
        mutate(&mut next);
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &next) } != 0 {
            return Err(SandboxError::Io(format!(
                "tcsetattr failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { fd, orig })
    }
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig) };
    }
}

struct SigIntGuard {
    prev: libc::sigaction,
}

impl SigIntGuard {
    fn install() -> Result<Self, SandboxError> {
        SECRET_SIGINT_FLAG.store(false, Ordering::Release);
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = secret_sigint_handler as *const () as libc::sighandler_t;
        sa.sa_flags = 0; // Explicitly omit SA_RESTART so read() interrupts with EINTR.
        unsafe { libc::sigemptyset(&mut sa.sa_mask) };

        let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(libc::SIGINT, &sa, &mut prev) } != 0 {
            return Err(SandboxError::Io(format!(
                "sigaction(SIGINT) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { prev })
    }
}

impl Drop for SigIntGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::sigaction(libc::SIGINT, &self.prev, std::ptr::null_mut()) };
    }
}

/// Prompts on stderr and reads a single line from stdin with terminal `ECHO` disabled.
///
/// Installs an async-signal-safe `SIGINT` handler (without `SA_RESTART`) so `Ctrl+C`
/// cleanly restores `termios` via [`TermiosGuard`] before returning
/// [`SandboxError::Cancelled`]. Fails closed with [`SandboxError::Unavailable`] if
/// stdin is not a TTY.
pub fn read_secret_line_tty(prompt: &str) -> Result<String, SandboxError> {
    if !is_tty_stdin() {
        return Err(SandboxError::Unavailable(
            "stdin is not a terminal; cannot read secret interactively".to_string(),
        ));
    }
    let _prompt_lock = SECRET_PROMPT_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    {
        let mut err = std::io::stderr();
        let _ = err.write_all(prompt.as_bytes());
        let _ = err.flush();
    }

    let _termios = TermiosGuard::apply(libc::STDIN_FILENO, |t| {
        t.c_lflag &= !libc::ECHO;
    })?;
    let _sigint = SigIntGuard::install()?;

    let mut bytes = Vec::new();
    let mut b = 0u8;
    loop {
        let rc = unsafe { libc::read(libc::STDIN_FILENO, &mut b as *mut u8 as *mut _, 1) };
        if rc == 1 {
            if b == b'\n' {
                break;
            }
            if bytes.len() >= MAX_SECRET_LINE_BYTES {
                bytes.fill(0);
                let _ = std::io::stderr().write_all(b"\n");
                return Err(SandboxError::SizeLimitExceeded {
                    limit: MAX_SECRET_LINE_BYTES,
                });
            }
            bytes.push(b);
        } else if rc == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                if SECRET_SIGINT_FLAG.load(Ordering::Acquire) {
                    bytes.fill(0);
                    let _ = std::io::stderr().write_all(b"\n");
                    return Err(SandboxError::Cancelled);
                }
                continue;
            }
            bytes.fill(0);
            let _ = std::io::stderr().write_all(b"\n");
            return Err(SandboxError::Io(format!("read secret from tty: {err}")));
        }
    }

    let _ = std::io::stderr().write_all(b"\n");
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    String::from_utf8(bytes).map_err(|e| {
        let mut raw = e.into_bytes();
        raw.fill(0);
        SandboxError::Io("secret input is not valid UTF-8".to_string())
    })
}

/// Reads a single ASCII-lowercased keypress matching `allowed` from stdin with
/// `ICANON | ECHO` disabled while preserving `ISIG` so `Ctrl+C` still delivers `SIGINT`.
///
/// Polls every `100 ms`, returning `Ok(None)` immediately when `cancel` is set or on EOF.
pub fn read_single_key_tty(
    allowed: &[char],
    cancel: &AtomicBool,
) -> Result<Option<char>, SandboxError> {
    if !is_tty_stdin() {
        return Err(SandboxError::Unavailable(
            "stdin is not a terminal; cannot read single key interactively".to_string(),
        ));
    }
    let _termios = TermiosGuard::apply(libc::STDIN_FILENO, |t| {
        t.c_lflag &= !(libc::ICANON | libc::ECHO);
        t.c_lflag |= libc::ISIG;
        t.c_cc[libc::VMIN] = 0;
        t.c_cc[libc::VTIME] = 0;
    })?;

    let mut pfd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };

    loop {
        if cancel.load(Ordering::Acquire) {
            return Ok(None);
        }
        pfd.revents = 0;
        let rc = unsafe { libc::poll(&mut pfd, 1, SINGLE_KEY_POLL_MS) };
        if rc == 0 {
            continue;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                if cancel.load(Ordering::Acquire) {
                    return Ok(None);
                }
                continue;
            }
            return Err(SandboxError::Io(format!("poll tty: {err}")));
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            let mut b = 0u8;
            let n = unsafe { libc::read(libc::STDIN_FILENO, &mut b as *mut u8 as *mut _, 1) };
            if n == 0 {
                return Ok(None);
            }
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    if cancel.load(Ordering::Acquire) {
                        return Ok(None);
                    }
                    continue;
                }
                return Err(SandboxError::Io(format!("read key from tty: {err}")));
            }
            let ch = (b as char).to_ascii_lowercase();
            if allowed.iter().any(|a| a.eq_ignore_ascii_case(&ch)) {
                return Ok(Some(ch));
            }
        } else if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tty_helpers_fail_closed_when_not_a_tty() {
        // Test runner pipes stdin/stdout or may attach non-TTY fds; when non-TTY,
        // verify fail-closed errors and None terminal_size.
        if !is_tty_stdin() {
            assert!(matches!(
                read_secret_line_tty("key: "),
                Err(SandboxError::Unavailable(_))
            ));
            let cancel = AtomicBool::new(false);
            assert!(matches!(
                read_single_key_tty(&['a', 'd', 'i'], &cancel),
                Err(SandboxError::Unavailable(_))
            ));
        }
        if !is_tty_stdout() {
            assert_eq!(terminal_size(), None);
        }
    }
}
