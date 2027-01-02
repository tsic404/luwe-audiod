pub trait MonotonicClock: Send + Sync {
    fn now_ns(&self) -> Option<u64>;
}

pub struct BoottimeClock;

impl MonotonicClock for BoottimeClock {
    fn now_ns(&self) -> Option<u64> {
        let mut timespec = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // CLOCK_BOOTTIME is the shared monotonic domain required for evidence age.
        let result = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut timespec) };
        if result != 0 {
            return None;
        }
        let seconds = u64::try_from(timespec.tv_sec).ok()?;
        let nanoseconds = u64::try_from(timespec.tv_nsec).ok()?;
        seconds.checked_mul(1_000_000_000)?.checked_add(nanoseconds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boottime_clock_is_positive_and_non_decreasing() {
        let clock = BoottimeClock;
        let first = clock.now_ns().expect("boottime");
        let second = clock.now_ns().expect("boottime");
        assert!(first > 0);
        assert!(second >= first);
    }
}
