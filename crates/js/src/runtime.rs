use rquickjs::{AsyncContext, AsyncRuntime, CatchResultExt, CaughtError, Ctx, JobError};
use std::{
    cell::Cell,
    future::{poll_fn, Future},
    io,
    pin::pin,
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::sync::Notify;

pub(super) const TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct Runtime {
    context: AsyncContext,
    deadline: Rc<Cell<Instant>>,
    waiters: Notify,
}

// rquickjs keeps just the last task's waker for all native futures. When
// any caller exits (including cancellation), let one remaining caller poll
// the shared queue and register a live waker. It can drive every lookup.
struct WakeNext<'a>(&'a Notify);

impl Drop for WakeNext<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

fn job_error(ctx: &Ctx, error: JobError) -> io::Error {
    match error.into_value(ctx) {
        Ok(value) => io::Error::other(CaughtError::from_error(ctx, ctx.throw(value)).to_string()),
        Err(_) => io::Error::other(error),
    }
}

// async_with skips the job queue on immediate completion, and drain_jobs
// stops at the first exception. Keep the first failure but finish all ready
// microtasks here so a later caller doesn't inherit an old exception.
fn finish_call<T>(ctx: &Ctx, mut result: io::Result<T>) -> io::Result<T> {
    while let Err(error) = ctx.drain_jobs() {
        if result.is_ok() {
            result = Err(job_error(ctx, error));
        }
    }
    result
}

impl Runtime {
    pub async fn new() -> io::Result<Self> {
        let rt = AsyncRuntime::new().map_err(io::Error::other)?;
        rt.set_memory_limit(16 * 1024 * 1024).await;
        rt.set_max_stack_size(512 * 1024).await;
        let deadline = Rc::new(Cell::new(Instant::now()));
        let interrupt = deadline.clone();
        rt.set_interrupt_handler(Some(Box::new(move || Instant::now() >= interrupt.get())))
            .await;
        let context = AsyncContext::full(&rt).await.map_err(io::Error::other)?;
        Ok(Self {
            context,
            deadline,
            waiters: Notify::new(),
        })
    }

    pub async fn execute<T: 'static>(
        &self,
        call: impl for<'js> AsyncFnOnce(Ctx<'js>) -> rquickjs::Result<T>,
    ) -> io::Result<T> {
        let _wake_next = WakeNext(&self.waiters);
        let mut task = pin!(self.context.async_with(async |ctx| {
            let result = call(ctx.clone())
                .await
                .catch(&ctx)
                .map_err(|e| io::Error::other(e.to_string()));
            finish_call(&ctx, result)
        }));
        // async_with releases the runtime on Pending. Reset the interrupt budget
        // per poll so concurrent DNS waits don't count as script execution time.
        let mut run = poll_fn(|cx| {
            self.deadline
                .set(Instant::now() + Duration::from_millis(100));
            task.as_mut().poll(cx)
        });
        loop {
            tokio::select! {
                biased;
                result = &mut run => return match result {
                    Ok(result) => result,
                    Err(error) => self.context.with(|ctx| {
                        finish_call(&ctx, Err(job_error(&ctx, error)))
                    }).await,
                },
                _ = self.waiters.notified() => {}
            }
        }
    }
}
