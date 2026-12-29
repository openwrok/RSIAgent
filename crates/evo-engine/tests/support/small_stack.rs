//! Runs one path on a thread whose stack size the test names. A path that does
//! not fit aborts the test process, which is the failure being tested for.
// Each test target that includes this file uses only part of it.
#![allow(dead_code)]

use std::future::Future;

/// Half again under, and exactly, what a tokio worker thread gets by default.
pub const HALF_AGAIN_UNDER_KIB: usize = 1536;
pub const WORKER_DEFAULT_KIB: usize = 2048;

/// Runs `work` to its end on a thread with `kib` KiB of stack. The future is
/// built and polled there; the ambient runtime drives its I/O and timers, so the
/// caller's runtime must be multi-threaded.
pub fn on_stack<F: Future>(kib: usize, work: impl FnOnce() -> F + Send) -> F::Output
where
    F::Output: Send,
{
    let runtime = tokio::runtime::Handle::current();
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(kib * 1024)
            .spawn_scoped(scope, || runtime.block_on(work()))
            .unwrap()
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}
