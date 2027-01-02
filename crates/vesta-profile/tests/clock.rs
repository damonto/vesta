use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
use vesta_profile::CardClock;

#[test]
fn resume_excludes_suspended_time_and_restart_clears_elapsed_time() {
    static MICROS: AtomicU32 = AtomicU32::new(100);
    let clock = CardClock::new(|| u64::from(MICROS.load(Relaxed)));
    MICROS.store(155, Relaxed);
    assert_eq!(clock.elapsed(), 55);

    MICROS.store(1_000, Relaxed);
    let resumed = clock.resume(55);
    assert_eq!(resumed.elapsed(), 55);
    MICROS.store(1_007, Relaxed);
    assert_eq!(resumed.elapsed(), 62);
    assert_eq!(resumed.restart().elapsed(), 0);
}

#[test]
fn elapsed_saturates_at_the_signed_limit() {
    let clock = CardClock::new(|| 100);
    assert_eq!(clock.resume(u64::MAX).elapsed(), i64::MAX);
}
