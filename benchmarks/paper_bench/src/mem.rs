#[cfg(unix)]
pub fn peak_rss_bytes() -> u64 {
    use std::mem::MaybeUninit;
    unsafe {
        let mut usage = MaybeUninit::<libc::rusage>::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) != 0 {
            return 0;
        }
        let usage = usage.assume_init();
        let raw = usage.ru_maxrss as u64;
        if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
            raw
        } else {
            raw * 1024
        }
    }
}

#[cfg(not(unix))]
pub fn peak_rss_bytes() -> u64 {
    0
}
