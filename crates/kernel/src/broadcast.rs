use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use sqlx::{Acquire, PgConnection, PgPool, postgres::PgListener};
use tokio::{
    sync::{mpsc, watch},
    time::sleep,
};

const CHANNEL: &str = "kernel_invalidate";
const RETRY: Duration = Duration::from_secs(1);

type Handler = Arc<dyn Fn(Option<&str>) + Send + Sync>;

#[derive(Clone)]
pub struct Broadcast {
    outgoing: mpsc::UnboundedSender<String>,
    pending: Arc<Mutex<Option<mpsc::UnboundedReceiver<String>>>>,
    handlers: Arc<RwLock<HashMap<&'static str, Handler>>>,
}

impl std::fmt::Debug for Broadcast {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Broadcast")
    }
}

impl Default for Broadcast {
    fn default() -> Self {
        let (outgoing, pending) = mpsc::unbounded_channel();
        Self { outgoing, pending: Arc::new(Mutex::new(Some(pending))), handlers: Arc::default() }
    }
}

impl Broadcast {
    pub fn subscribe(&self, topic: &'static str, handler: impl Fn(Option<&str>) + Send + Sync + 'static) {
        if let Ok(mut handlers) = self.handlers.write() {
            handlers.insert(topic, Arc::new(handler));
        }
    }

    pub fn send(&self, topic: &'static str, key: &str) {
        let _ = self.outgoing.send(format!("{topic} {key}"));
    }

    pub async fn send_on_commit(
        conn: &mut PgConnection,
        topic: &'static str,
        key: &str,
    ) -> Result<(), sqlx::Error> {
        Self::send_raw(conn, &format!("{topic} {key}")).await
    }

    fn dispatch(&self, message: Option<&str>) {
        let Ok(handlers) = self.handlers.read() else {
            return;
        };
        match message.and_then(|message| message.split_once(' ')) {
            Some((topic, key)) => {
                if let Some(handler) = handlers.get(topic) {
                    handler(Some(key));
                }
            }
            None => handlers.values().for_each(|handler| handler(None)),
        }
    }

    pub async fn run(self, db: PgPool, mut shutdown: watch::Receiver<bool>) -> Result<(), sqlx::Error> {
        let Some(mut outgoing) = self.pending.lock().ok().and_then(|mut pending| pending.take()) else {
            return Ok(());
        };
        let mut unsent = None;
        while !*shutdown.borrow() {
            if let Err(error) = self.relay(&db, &mut outgoing, &mut unsent, &mut shutdown).await {
                tracing::warn!(%error, "cache broadcast interrupted");
                self.dispatch(None);
                tokio::select! {
                    () = sleep(RETRY) => {}
                    _ = shutdown.changed() => {}
                }
            }
        }
        let mut conn = db.acquire().await?;
        for message in unsent.into_iter().chain(std::iter::from_fn(|| outgoing.try_recv().ok())) {
            Self::send_raw(&mut conn, &message).await?;
        }
        Ok(())
    }

    async fn relay(
        &self,
        db: &PgPool,
        outgoing: &mut mpsc::UnboundedReceiver<String>,
        unsent: &mut Option<String>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), sqlx::Error> {
        let mut listener = PgListener::connect_with(db).await?;
        listener.eager_reconnect(false);
        listener.listen(CHANNEL).await?;
        self.dispatch(None);
        loop {
            if let Some(message) = unsent.take() {
                let sent = match listener.acquire().await {
                    Ok(conn) => Self::send_raw(conn, &message).await,
                    Err(error) => Err(error),
                };
                if let Err(error) = sent {
                    *unsent = Some(message);
                    return Err(error);
                }
                continue;
            }
            if *shutdown.borrow() {
                return Ok(());
            }
            tokio::select! {
                Some(message) = outgoing.recv() => *unsent = Some(message),
                notification = listener.try_recv() => match notification? {
                    Some(notification) => self.dispatch(Some(notification.payload())),
                    None => return Err(sqlx::Error::Protocol("listener connection lost".into())),
                },
                _ = shutdown.changed() => {}
            }
        }
    }

    async fn send_raw(conn: &mut PgConnection, message: &str) -> Result<(), sqlx::Error> {
        sqlx::query!("SELECT pg_notify($1, $2)", CHANNEL, message).execute(conn).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn dispatches_by_topic_and_resets_everything_on_gaps() {
        let broadcast = Broadcast::default();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        broadcast.subscribe("tenancy", move |key| {
            counter.fetch_add(if key == Some("org:1") { 1 } else { 10 }, Ordering::SeqCst);
        });
        broadcast.dispatch(Some("tenancy org:1"));
        broadcast.dispatch(Some("billing org:1"));
        broadcast.dispatch(None);
        assert_eq!(hits.load(Ordering::SeqCst), 11);
    }
}
