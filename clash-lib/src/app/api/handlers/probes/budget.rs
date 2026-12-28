//! One controller owns one gate. Dropping the HTTP future releases the lease
//! and drops every in-flight step, including those waiting for a slot.
use std::{collections::VecDeque, future::Future, sync::Mutex, time::Duration};

use futures::{StreamExt, TryStreamExt, stream};
use http::StatusCode;
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const PARALLEL: usize = 2;
const MAX_CANCELLATIONS: usize = 16;
const COOLDOWN: Duration = Duration::from_secs(5);
const ROUND: Duration = Duration::from_secs(20);
const STEP: Duration = Duration::from_secs(5);

#[derive(Default)]
struct State {
    active: Option<(Uuid, CancellationToken)>,
    started: Option<Instant>,
    // A DELETE on a different connection may overtake a pending POST.
    cancelled: VecDeque<(Uuid, Instant)>,
}

#[derive(Default)]
pub(super) struct Gate(Mutex<State>);

pub(super) struct Lease<'a> {
    gate: &'a Gate,
    cancel: CancellationToken,
}

impl Gate {
    pub(super) fn enter(&self, id: Uuid) -> Result<Lease<'_>, StatusCode> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.cancelled.retain(|(_, at)| at.elapsed() < ROUND);
        if state
            .cancelled
            .iter()
            .any(|(cancelled, _)| *cancelled == id)
        {
            return Err(StatusCode::REQUEST_TIMEOUT);
        }
        if state.active.is_some()
            || state.started.is_some_and(|time| time.elapsed() < COOLDOWN)
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let cancel = CancellationToken::new();
        state.active = Some((id, cancel.clone()));
        Ok(Lease { gate: self, cancel })
    }

    pub(super) fn cancel(&self, id: Uuid) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((running, cancel)) = &state.active
            && id == *running
        {
            cancel.cancel();
            return;
        }
        if state.cancelled.len() == MAX_CANCELLATIONS {
            state.cancelled.pop_front();
        }
        state.cancelled.push_back((id, Instant::now()));
    }
}

impl Lease<'_> {
    // Invalid requests must not consume the cooldown for the next valid one.
    pub(super) fn started(&self) {
        self.gate
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .started = Some(Instant::now());
    }

    pub(super) async fn run<T>(
        &self,
        shutdown: &CancellationToken,
        work: impl Future<Output = Result<T, StatusCode>>,
    ) -> Result<T, StatusCode> {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => Err(StatusCode::CONFLICT),
            _ = self.cancel.cancelled() => Err(StatusCode::REQUEST_TIMEOUT),
            result = timeout(ROUND, work) => result.map_err(|_| StatusCode::GATEWAY_TIMEOUT)?,
        }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.gate.0.lock().unwrap_or_else(|e| e.into_inner()).active = None;
    }
}

pub(super) async fn step<T>(work: impl Future<Output = T>) -> (Option<T>, u64) {
    let start = Instant::now();
    let value = timeout(STEP, work).await.ok();
    (value, start.elapsed().as_millis() as u64)
}

/// Keep request order on the wire without blocking the next slot on a slow
/// first path. No JoinHandle can outlive the request.
pub(super) async fn paths<T, F>(jobs: Vec<F>) -> Result<Vec<T>, StatusCode>
where
    F: Future<Output = Result<T, StatusCode>>,
{
    let mut results: Vec<_> = stream::iter(jobs.into_iter().enumerate())
        .map(|(index, job)| async move { job.await.map(|result| (index, result)) })
        .buffer_unordered(PARALLEL)
        .try_collect()
        .await?;
    results.sort_unstable_by_key(|(index, _)| *index);
    Ok(results.into_iter().map(|(_, value)| value).collect())
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, future::pending};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn early_cancellation_expires_and_memory_is_bounded() {
        let gate = Gate::default();
        for _ in 0..128 {
            gate.cancel(Uuid::new_v4());
        }
        let id = Uuid::new_v4();
        gate.cancel(id);
        assert_eq!(gate.0.lock().unwrap().cancelled.len(), MAX_CANCELLATIONS);
        assert!(matches!(gate.enter(id), Err(StatusCode::REQUEST_TIMEOUT)));
        // A different request may still run. Dropping its future releases the slot.
        let shutdown = CancellationToken::new();
        {
            let lease = gate.enter(Uuid::new_v4()).unwrap();
            let work = lease.run::<()>(&shutdown, pending());
            tokio::pin!(work);
            assert!(futures::poll!(&mut work).is_pending());
        }
        tokio::time::advance(ROUND).await;
        assert!(gate.enter(id).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn limits_time_and_preserves_input_order() {
        let active = Cell::new(0);
        let peak = Cell::new(0);
        let task = async |n| {
            active.set(active.get() + 1);
            peak.set(peak.get().max(active.get()));
            tokio::time::sleep(Duration::from_millis(n)).await;
            active.set(active.get() - 1);
            Ok(n)
        };
        let values = paths(vec![task(40), task(10), task(30), task(20)])
            .await
            .unwrap();
        assert_eq!(values, [40, 10, 30, 20]);
        assert_eq!(peak.get(), PARALLEL);
        assert_eq!(step(pending::<()>()).await, (None, 5000));
        let gate = Gate::default();
        let shutdown = CancellationToken::new();
        let lease = gate.enter(Uuid::new_v4()).unwrap();
        let start = Instant::now();
        assert_eq!(
            lease.run::<()>(&shutdown, pending()).await,
            Err(StatusCode::GATEWAY_TIMEOUT)
        );
        assert_eq!(start.elapsed(), ROUND);
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_drops_running_steps_and_never_starts_queued_steps() {
        let gate = Gate::default();
        let id = Uuid::new_v4();
        let shutdown = CancellationToken::new();
        let entered = Cell::new(0);
        let held = tokio::sync::Semaphore::new(2);
        {
            let lease = gate.enter(id).unwrap();
            lease.started();
            let job = || async {
                let _permit = held.try_acquire().unwrap();
                entered.set(entered.get() + 1);
                pending::<Result<(), StatusCode>>().await
            };
            let work = lease.run(&shutdown, paths(vec![job(), job(), job(), job()]));
            tokio::pin!(work);
            assert!(futures::poll!(&mut work).is_pending());
            assert!(matches!(gate.enter(id), Err(StatusCode::TOO_MANY_REQUESTS)));
            gate.cancel(Uuid::new_v4());
            assert!(futures::poll!(&mut work).is_pending());
            gate.cancel(id);
            assert_eq!(work.await, Err(StatusCode::REQUEST_TIMEOUT));
        }
        assert_eq!(entered.get(), 2);
        assert_eq!(held.available_permits(), 2);
        assert!(matches!(gate.enter(id), Err(StatusCode::TOO_MANY_REQUESTS)));
        tokio::time::advance(COOLDOWN).await;
        drop(gate.enter(id).unwrap());
        shutdown.cancel();
        assert_eq!(
            gate.enter(id)
                .unwrap()
                .run(&shutdown, async { Ok(()) })
                .await,
            Err(StatusCode::CONFLICT)
        );
    }
}
