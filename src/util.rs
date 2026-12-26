//! Small helpers shared by the other modules.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

/// Prints to stderr. `eprintln!` panics when stderr is gone, for example after
/// the terminal was closed.
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn now_secs() -> u64 {
    now_ms() / 1000
}

/// Seconds since boot, counting time spent suspended.
pub fn boottime() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
}

pub fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_else(|_| "localhost".into())
}

pub fn random_bytes(n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

/// Hands memory that is free again back to the system. By itself the allocator
/// of glibc keeps tens of megabytes after somebody needed them for a moment.
pub fn release_memory() {
    #[cfg(target_env = "gnu")]
    // SAFETY: touches nothing that is in use, and may be called at any time.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Writes a file only its owner can read, replacing the old one in one step so
/// that a crash cannot leave half a file behind.
pub fn replace_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

/// Moves a file that cannot be read out of the way instead of overwriting it.
pub fn set_aside(path: &Path, why: &str) {
    let aside = path.with_extension(format!("json.unreadable-{}", now_secs()));
    let kept = match fs::rename(path, &aside) {
        Ok(()) => format!("The old file is kept as {}", aside.display()),
        Err(e) => format!("The old file could not be set aside ({e})"),
    };
    log!(
        "netpulse: cannot read {} ({why}). {kept}. Starting without it",
        path.display()
    );
}

// A panic in one request must not take the dashboard down with it, so a
// poisoned lock is taken over. The guarded data is plain counters and lists
// that stay usable after an interrupted update.

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}

pub fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}

/// Starts a thread the program cannot run without. If it ever stops, the
/// process exits with an error so a service manager can restart it, rather
/// than serving numbers that no longer change.
pub fn spawn_critical(name: &'static str, f: impl FnOnce() + Send + 'static) {
    let result = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            log!("netpulse: the {name} thread stopped unexpectedly, exiting");
            std::process::exit(1);
        });
    if let Err(e) = result {
        log!("netpulse: cannot start the {name} thread: {e}");
        std::process::exit(1);
    }
}
