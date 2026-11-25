#![allow(clippy::unwrap_used)]

use std::time::Duration;

use kernel::{AppError, AppState, Event, JobSpec, Trigger, run_worker, testing};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::{
    sync::{mpsc, watch},
    time::timeout,
};

#[derive(Serialize, Deserialize)]
struct Signup {
    user: i32,
}

impl Event for Signup {
    const NAME: &'static str = "test.signup";
}

fn recorder(name: &'static str, trigger: Trigger, sender: mpsc::Sender<i32>) -> JobSpec {
    JobSpec::new(name, trigger, move |_: AppState, signup: Signup| {
        let sender = sender.clone();
        async move {
            sender.send(signup.user).await.map_err(AppError::internal)?;
            Ok(())
        }
    })
}

async fn with_worker<F: Future>(state: AppState, test: F) -> F::Output {
    let (stop, stopped) = watch::channel(false);
    let worker = tokio::spawn(run_worker(state, stopped));
    let output = test.await;
    stop.send(true).unwrap();
    worker.await.unwrap().unwrap();
    output
}

async fn next(receiver: &mut mpsc::Receiver<i32>) -> i32 {
    timeout(Duration::from_secs(10), receiver.recv()).await.unwrap().unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn runs_enqueued_jobs(db: PgPool) {
    let (sender, mut receiver) = mpsc::channel(4);
    let state = testing::state(db.clone(), [recorder("test.record", Trigger::Manual, sender)]);
    with_worker(state.clone(), async {
        let mut conn = db.acquire().await.unwrap();
        state.jobs.enqueue(&mut conn, "test.record", &Signup { user: 7 }).await.unwrap();
        assert_eq!(next(&mut receiver).await, 7);
    })
    .await;
    let done: i64 = sqlx::query_scalar("SELECT count(*) FROM kernel.jobs WHERE state = 'done'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(done, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn fans_out_events_only_after_commit(db: PgPool) {
    let (sender, mut receiver) = mpsc::channel(4);
    let state = testing::state(
        db.clone(),
        [
            recorder("test.welcome", Trigger::Event(Signup::NAME), sender.clone()),
            recorder("test.audit", Trigger::Event(Signup::NAME), sender),
        ],
    );
    with_worker(state.clone(), async {
        let mut rolled_back = db.begin().await.unwrap();
        state.jobs.publish(&mut rolled_back, &Signup { user: 1 }).await.unwrap();
        rolled_back.rollback().await.unwrap();

        let mut tx = db.begin().await.unwrap();
        state.jobs.publish(&mut tx, &Signup { user: 2 }).await.unwrap();
        tx.commit().await.unwrap();

        assert_eq!(next(&mut receiver).await, 2);
        assert_eq!(next(&mut receiver).await, 2);
    })
    .await;
}

#[sqlx::test(migrations = "./migrations")]
async fn retries_failed_jobs(db: PgPool) {
    let failing = JobSpec::new("test.fail", Trigger::Manual, |_: AppState, (): ()| async {
        Err(AppError::internal("boom"))
    });
    let state = testing::state(db.clone(), [failing]);
    with_worker(state.clone(), async {
        let mut conn = db.acquire().await.unwrap();
        state.jobs.enqueue(&mut conn, "test.fail", &()).await.unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                let attempts: i32 = sqlx::query_scalar(
                    "SELECT attempts FROM kernel.jobs WHERE state = 'pending' AND last_error = 'boom'",
                )
                .fetch_optional(&db)
                .await
                .unwrap()
                .unwrap_or_default();
                if attempts == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
    })
    .await;
}

#[sqlx::test(migrations = "./migrations")]
async fn registers_schedules_once(db: PgPool) {
    let tick =
        JobSpec::new("test.tick", Trigger::Every(Duration::from_secs(3600)), |_: AppState, (): ()| async {
            Ok(())
        });
    let state = testing::state(db.clone(), [tick]);
    with_worker(state.clone(), async {}).await;
    with_worker(state, async {}).await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM kernel.jobs WHERE name = 'test.tick'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(rows, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn rejects_unknown_jobs(db: PgPool) {
    let state = testing::state(db.clone(), []);
    let mut conn = db.acquire().await.unwrap();
    assert!(state.jobs.enqueue(&mut conn, "missing", &()).await.is_err());
}
