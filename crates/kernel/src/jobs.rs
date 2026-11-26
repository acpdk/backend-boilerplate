use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use sqlx::{PgConnection, PgPool, postgres::PgListener};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{sleep, timeout},
};
use uuid::Uuid;

use crate::{AppError, AppState, StartupError};

const CHANNEL: &str = "kernel_jobs";
const IDLE_WAIT: Duration = Duration::from_secs(5);
const LEASE: Duration = Duration::from_secs(300);
const JOB_TIMEOUT: Duration = Duration::from_secs(240);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_BACKOFF_SECS: f64 = 3600.0;
const MAX_ERROR_LEN: usize = 1000;

pub trait Event: Serialize {
    const NAME: &'static str;
}

#[derive(Debug, Clone, Copy)]
pub enum Trigger {
    Manual,
    Event(&'static str),
    Every(Duration),
}

type JobFuture = Pin<Box<dyn Future<Output = Result<(), AppError>> + Send>>;
type JobFn = Arc<dyn Fn(AppState, Value) -> JobFuture + Send + Sync>;

#[derive(Clone)]
pub struct JobSpec {
    pub name: &'static str,
    pub trigger: Trigger,
    run: JobFn,
}

impl JobSpec {
    pub fn new<T, F, Fut>(name: &'static str, trigger: Trigger, run: F) -> Self
    where
        T: DeserializeOwned + Send + 'static,
        F: Fn(AppState, T) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), AppError>> + Send + 'static,
    {
        let run = Arc::new(run);
        let run: JobFn = Arc::new(move |state, payload| {
            let run = Arc::clone(&run);
            Box::pin(async move { run(state, serde_json::from_value(payload)?).await })
        });
        Self { name, trigger, run }
    }
}

impl fmt::Debug for JobSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JobSpec")
            .field("name", &self.name)
            .field("trigger", &self.trigger)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct Jobs(Arc<Registry>);

#[derive(Debug)]
struct Registry {
    specs: HashMap<&'static str, JobSpec>,
    subscribers: HashMap<&'static str, Vec<String>>,
}

impl Jobs {
    pub fn new(specs: impl IntoIterator<Item = JobSpec>) -> Result<Self, StartupError> {
        let mut registry = Registry { specs: HashMap::new(), subscribers: HashMap::new() };
        for spec in specs {
            if let Trigger::Event(event) = spec.trigger {
                registry.subscribers.entry(event).or_default().push(spec.name.to_owned());
            }
            if registry.specs.insert(spec.name, spec.clone()).is_some() {
                return Err(StartupError::DuplicateJob(spec.name));
            }
        }
        Ok(Self(Arc::new(registry)))
    }

    pub async fn enqueue<T: Serialize>(
        &self,
        conn: &mut PgConnection,
        name: &'static str,
        payload: &T,
    ) -> Result<(), AppError> {
        if !self.0.specs.contains_key(name) {
            return Err(AppError::internal(format!("unknown job {name}")));
        }
        let payload = serde_json::to_value(payload)?;
        sqlx::query!("INSERT INTO kernel.jobs (name, payload) VALUES ($1, $2)", name, payload)
            .execute(conn)
            .await?;
        Ok(())
    }

    pub async fn enqueue_at<T: Serialize>(
        &self,
        conn: &mut PgConnection,
        name: &'static str,
        payload: &T,
        delay: Duration,
    ) -> Result<(), AppError> {
        if !self.0.specs.contains_key(name) {
            return Err(AppError::internal(format!("unknown job {name}")));
        }
        let payload = serde_json::to_value(payload)?;
        sqlx::query!(
            "INSERT INTO kernel.jobs (name, payload, run_at) VALUES ($1, $2, now() + make_interval(secs => $3))",
            name,
            payload,
            delay.as_secs_f64()
        )
        .execute(conn)
        .await?;
        Ok(())
    }

    pub async fn publish<E: Event>(&self, conn: &mut PgConnection, event: &E) -> Result<(), AppError> {
        let Some(subscribers) = self.0.subscribers.get(E::NAME) else {
            return Ok(());
        };
        let payload = serde_json::to_value(event)?;
        sqlx::query!(
            "INSERT INTO kernel.jobs (name, payload) SELECT unnest($1::text[]), $2",
            subscribers,
            payload
        )
        .execute(conn)
        .await?;
        Ok(())
    }

    async fn ensure_schedules(&self, db: &PgPool) -> Result<(), sqlx::Error> {
        let names: Vec<String> = self
            .0
            .specs
            .values()
            .filter(|spec| matches!(spec.trigger, Trigger::Every(_)))
            .map(|spec| spec.name.to_owned())
            .collect();
        sqlx::query!(
            "INSERT INTO kernel.jobs (name, scheduled) SELECT unnest($1::text[]), true
             ON CONFLICT (name) WHERE scheduled DO NOTHING",
            &names
        )
        .execute(db)
        .await?;
        Ok(())
    }
}

struct Claimed {
    id: Uuid,
    name: String,
    payload: Value,
    attempts: i32,
    max_attempts: i32,
}

pub async fn run_worker(state: AppState, mut shutdown: watch::Receiver<bool>) -> Result<(), sqlx::Error> {
    let mut listener = PgListener::connect_with(&state.db).await?;
    listener.eager_reconnect(false);
    listener.listen(CHANNEL).await?;
    state.jobs.ensure_schedules(&state.db).await?;
    let slots = Arc::new(Semaphore::new(state.config.job_concurrency));
    let mut tasks = JoinSet::new();
    let running = Arc::new(Mutex::new(HashSet::new()));
    while !*shutdown.borrow() {
        let claimed = match claim(&state, slots.available_permits()).await {
            Ok(claimed) => claimed,
            Err(error) => {
                tracing::warn!(%error, "job claim failed");
                Vec::new()
            }
        };
        let idle = claimed.is_empty();
        for job in claimed {
            if let Ok(permit) = Arc::clone(&slots).acquire_owned().await {
                let state = state.clone();
                let running = Arc::clone(&running);
                let id = job.id;
                track(&running, id, true);
                tasks.spawn(async move {
                    execute(&state, job).await;
                    track(&running, id, false);
                    drop(permit);
                });
            }
        }
        while tasks.try_join_next().is_some() {}
        if idle {
            tokio::select! {
                notification = listener.try_recv() => {
                    if !matches!(notification, Ok(Some(_))) {
                        sleep(IDLE_WAIT).await;
                    }
                }
                () = sleep(IDLE_WAIT) => {}
                _ = shutdown.changed() => {}
                Some(_) = tasks.join_next() => {}
            }
        }
    }
    if timeout(DRAIN_TIMEOUT, async { while tasks.join_next().await.is_some() {} }).await.is_err() {
        tasks.abort_all();
        let abandoned: Vec<Uuid> =
            running.lock().map_or_else(|_| Vec::new(), |ids| ids.iter().copied().collect());
        tracing::warn!(jobs = abandoned.len(), "job drain timed out, releasing claims");
        sqlx::query!(
            "UPDATE kernel.jobs SET state = 'pending', run_at = now(), locked_until = NULL, attempts = greatest(attempts - 1, 0)
             WHERE id = ANY($1) AND state = 'running'",
            &abandoned
        )
        .execute(&state.db)
        .await?;
    }
    Ok(())
}

fn track(running: &Mutex<HashSet<Uuid>>, id: Uuid, active: bool) {
    if let Ok(mut ids) = running.lock() {
        if active {
            ids.insert(id);
        } else {
            ids.remove(&id);
        }
    }
}

async fn claim(state: &AppState, limit: usize) -> Result<Vec<Claimed>, sqlx::Error> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let names: Vec<&str> = state.jobs.0.specs.keys().copied().collect();
    sqlx::query_as!(
        Claimed,
        "WITH exhausted AS (
            UPDATE kernel.jobs SET
              state = CASE WHEN scheduled THEN 'pending' ELSE 'dead' END,
              attempts = CASE WHEN scheduled THEN 0 ELSE attempts END,
              run_at = CASE WHEN scheduled THEN now() + interval '1 hour' ELSE run_at END,
              payload = CASE WHEN scheduled THEN payload ELSE 'null'::jsonb END,
              finished_at = CASE WHEN scheduled THEN NULL ELSE now() END,
              locked_until = NULL,
              last_error = 'lease expired on the last attempt'
            WHERE state = 'running' AND locked_until < now() AND attempts >= max_attempts
        ),
        pending AS (
            SELECT id FROM kernel.jobs
            WHERE state = 'pending' AND run_at <= now() AND name = ANY($3)
            ORDER BY run_at
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        ),
        expired AS (
            SELECT id FROM kernel.jobs
            WHERE state = 'running' AND locked_until < now() AND attempts < max_attempts AND name = ANY($3)
            ORDER BY locked_until
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        ),
        due AS (SELECT id FROM expired UNION ALL SELECT id FROM pending LIMIT $1)
        UPDATE kernel.jobs AS job
        SET state = 'running', attempts = job.attempts + 1, locked_until = now() + make_interval(secs => $2)
        FROM due WHERE job.id = due.id
        RETURNING job.id, job.name, job.payload, job.attempts, job.max_attempts",
        i64::try_from(limit).unwrap_or(i64::MAX),
        LEASE.as_secs_f64(),
        &names as &[&str]
    )
    .fetch_all(&state.db)
    .await
}

pub async fn run_due_jobs(state: &AppState) -> Result<usize, sqlx::Error> {
    let mut total = 0;
    loop {
        let claimed = claim(state, 32).await?;
        if claimed.is_empty() {
            return Ok(total);
        }
        total += claimed.len();
        for job in claimed {
            execute(state, job).await;
        }
    }
}

async fn execute(state: &AppState, job: Claimed) {
    let spec = state.jobs.0.specs.get(job.name.as_str()).cloned();
    let outcome = match &spec {
        None => Err("unknown job".to_owned()),
        Some(spec) => {
            let mut handle = AbortOnDrop(tokio::spawn((spec.run)(state.clone(), job.payload)));
            match timeout(JOB_TIMEOUT, &mut handle.0).await {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(error))) => Err(error.to_string()),
                Ok(Err(_)) => Err("job panicked".to_owned()),
                Err(_) => Err("job timed out".to_owned()),
            }
        }
    };
    let label = if outcome.is_ok() { "ok" } else { "error" };
    metrics::counter!("jobs_total", "name" => job.name.clone(), "outcome" => label).increment(1);
    let next = next_state(spec.map(|spec| spec.trigger), job.attempts, job.max_attempts, outcome);
    if let Err(error) = finish(&state.db, job.id, next).await {
        tracing::error!(%error, job = %job.name, "job state update failed");
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug, PartialEq)]
struct NextState {
    state: &'static str,
    delay_secs: f64,
    reset_attempts: bool,
    error: Option<String>,
}

fn next_state(
    trigger: Option<Trigger>,
    attempts: i32,
    max_attempts: i32,
    outcome: Result<(), String>,
) -> NextState {
    let error = outcome.err().map(|mut message| {
        message.truncate(message.floor_char_boundary(MAX_ERROR_LEN));
        message
    });
    match (trigger, error) {
        (Some(Trigger::Every(every)), error) => {
            NextState { state: "pending", delay_secs: every.as_secs_f64(), reset_attempts: true, error }
        }
        (_, None) => NextState { state: "done", delay_secs: 0.0, reset_attempts: false, error: None },
        (None, error) => NextState { state: "dead", delay_secs: 0.0, reset_attempts: false, error },
        (_, error) if attempts >= max_attempts => {
            NextState { state: "dead", delay_secs: 0.0, reset_attempts: false, error }
        }
        (_, error) => NextState {
            state: "pending",
            delay_secs: 2f64.powi(attempts).min(MAX_BACKOFF_SECS),
            reset_attempts: false,
            error,
        },
    }
}

async fn finish(db: &PgPool, id: Uuid, next: NextState) -> Result<(), sqlx::Error> {
    sqlx::query!(
        "UPDATE kernel.jobs
         SET state = $2,
             run_at = now() + make_interval(secs => $3),
             attempts = CASE WHEN $4 THEN 0 ELSE attempts END,
             last_error = $5,
             payload = CASE WHEN $2 IN ('done', 'dead') THEN 'null'::jsonb ELSE payload END,
             locked_until = NULL,
             finished_at = CASE WHEN $2 IN ('done', 'dead') THEN now() END
         WHERE id = $1",
        id,
        next.state,
        next.delay_secs,
        next.reset_attempts,
        next.error
    )
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_with_exponential_backoff() {
        let next = next_state(Some(Trigger::Manual), 3, 10, Err("boom".into()));
        assert_eq!(next.state, "pending");
        assert!((next.delay_secs - 8.0).abs() < f64::EPSILON);
    }

    #[test]
    fn caps_backoff() {
        let next = next_state(Some(Trigger::Manual), 30, 40, Err("boom".into()));
        assert!((next.delay_secs - MAX_BACKOFF_SECS).abs() < f64::EPSILON);
    }

    #[test]
    fn dies_after_max_attempts() {
        assert_eq!(next_state(Some(Trigger::Manual), 10, 10, Err("boom".into())).state, "dead");
    }

    #[test]
    fn unknown_jobs_die() {
        assert_eq!(next_state(None, 1, 10, Err("unknown job".into())).state, "dead");
    }

    #[test]
    fn schedules_always_reschedule() {
        let every = Some(Trigger::Every(Duration::from_secs(60)));
        let next = next_state(every, 10, 10, Err("boom".into()));
        assert_eq!(next.state, "pending");
        assert!(next.reset_attempts);
        assert!((next.delay_secs - 60.0).abs() < f64::EPSILON);
    }

    #[test]
    fn truncates_multibyte_errors_on_char_boundaries() {
        let next = next_state(Some(Trigger::Manual), 1, 10, Err("é".repeat(800)));
        assert!(
            next.error.is_some_and(|error| error.len() <= MAX_ERROR_LEN && error.chars().all(|c| c == 'é'))
        );
    }

    #[test]
    fn truncates_errors() {
        let next = next_state(Some(Trigger::Manual), 1, 10, Err("x".repeat(5000)));
        assert_eq!(next.error.map(|error| error.len()), Some(MAX_ERROR_LEN));
    }
}
