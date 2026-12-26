//! Scoped diagnostics for offline installation tests built with `local-replay`.
use super::Execution;
use core::cell::Cell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Inactive,
    Observe,
    CompareScratch,
}

std::thread_local! {
    static MODE: Cell<Mode> = const { Cell::new(Mode::Inactive) };
}

/// Observe installer returns on the calling thread, including returns after
/// registration. The optional comparison supplies private scratch storage
/// only to registered Toolkit installers in offline Profile tests.
pub fn trace_installers(compare_scratch: bool, run: impl FnOnce()) {
    struct Restore(Mode);
    impl Drop for Restore {
        fn drop(&mut self) {
            MODE.set(self.0);
        }
    }

    let mode = if compare_scratch {
        Mode::CompareScratch
    } else {
        Mode::Observe
    };
    let _restore = Restore(MODE.replace(mode));
    run();
}

pub(super) fn helper_type_mismatch() {
    if MODE.get() != Mode::Inactive {
        std::eprintln!("QUEUE_CAP helper_type_mismatch");
    }
}

pub(super) fn record(cx: &Execution<'_>, returned_void: bool) {
    if MODE.get() != Mode::Inactive {
        let registered = cx.pending_instance_aid.is_none();
        let normal =
            registered && returned_void && cx.raised.is_none() && !cx.exception_from_applet;
        std::eprintln!(
            "QUEUE_CALL {} {registered} {normal} {:?}",
            cx.environment.current,
            cx.raised
        );
    }
}

pub(super) fn uses_isolated_scratch(cx: &Execution<'_>) -> bool {
    let env = &cx.environment;
    if MODE.get() != Mode::CompareScratch
        || !cx.installing
        || cx.pending_instance_aid.is_some()
        || !env.replay_toolkit
        || env.uicc_command_array.is_some()
        || env.volatile_array_contexts != 0
        || !env.installing_package.is_some_and(|(owner, package)| {
            owner == env.current && package.interfaces.toolkit_package.is_some()
        })
    {
        return false;
    }
    // The normal allocator zeroes the global array when no command is attached.
    if cx.volatile_array.is_none() {
        std::eprintln!("QUEUE_SCRATCH {}", env.current);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_is_thread_local_and_restores_the_previous_mode_on_unwind() {
        assert_eq!(MODE.get(), Mode::Inactive);
        trace_installers(false, || {
            assert!(std::panic::catch_unwind(|| trace_installers(true, || {
                assert_eq!(MODE.get(), Mode::CompareScratch);
                assert_eq!(
                    std::thread::spawn(|| MODE.get()).join().unwrap(),
                    Mode::Inactive
                );
                panic!("aborted comparison");
            }))
            .is_err());
            assert_eq!(MODE.get(), Mode::Observe);
        });
        assert_eq!(MODE.get(), Mode::Inactive);
    }
}
