//! Scoped diagnostics for offline installation tests built with `local-replay`.
use super::Execution;
use core::cell::Cell;

std::thread_local! {
    static TRACING: Cell<bool> = const { Cell::new(false) };
}

/// Observe installer returns on the calling thread, including returns after registration.
pub fn observe_installers(run: impl FnOnce()) {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            TRACING.set(self.0);
        }
    }

    let _restore = Restore(TRACING.replace(true));
    run();
}

pub(super) fn helper_type_mismatch() {
    if TRACING.get() {
        std::eprintln!("QUEUE_CAP helper_type_mismatch");
    }
}

pub(super) fn record(cx: &Execution<'_>, returned_void: bool) {
    if TRACING.get() {
        let registered = cx.pending_instance_aid.is_none();
        // RE §7.6.2 treats an open transaction at return as an uncaught exception.
        let normal = registered
            && returned_void
            && cx.transaction.is_none()
            && cx.raised.is_none()
            && !cx.exception_from_applet;
        std::eprintln!(
            "QUEUE_CALL {} {registered} {normal} {:?}",
            cx.environment.current,
            cx.raised
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_is_thread_local_and_restored_on_unwind() {
        assert!(!TRACING.get());
        observe_installers(|| {
            assert!(std::panic::catch_unwind(|| observe_installers(|| {
                assert!(TRACING.get());
                assert!(!std::thread::spawn(|| TRACING.get()).join().unwrap());
                panic!("interrupted replay");
            }))
            .is_err());
            assert!(TRACING.get());
        });
        assert!(!TRACING.get());
    }
}
