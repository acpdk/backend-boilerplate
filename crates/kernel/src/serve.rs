use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{Router, routing::get};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::watch,
    time::timeout,
};

use sqlx::PgPool;

use crate::{
    AppState, Broadcast, Config, Env, Jobs, Module, Permissions, Services, StartupError, Vault, db, http,
    jobs, mail, privacy::PersonalDataRegistry, telemetry,
};

const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

pub async fn migrate(config: Config, modules: &[Box<dyn Module>]) -> Result<(), StartupError> {
    let db = db::connect(&config).await?;
    db::migrator(modules)?.run(&db).await?;
    db::vault_migrator().run(&db::connect_vault(&config, &db).await?).await?;
    tracing::info!("migrations applied");
    Ok(())
}

pub fn assemble(
    config: Config,
    env: &Env,
    db: PgPool,
    vault_db: PgPool,
    modules: &[Box<dyn Module>],
    mut services: Services,
) -> Result<AppState, StartupError> {
    services.insert(Arc::new(Permissions::new(modules.iter().flat_map(|module| module.permissions()))?));
    let master_key = config.master_key.ok_or(crate::ConfigError::Missing("APP_MASTER_KEY_FILE"))?;
    let blind_index_key =
        config.blind_index_key.ok_or(crate::ConfigError::Missing("APP_BLIND_INDEX_KEY_FILE"))?;
    services.insert(Arc::new(Vault::new(vault_db, &master_key, blind_index_key)?));
    services.insert(PersonalDataRegistry(Arc::new(
        modules.iter().filter_map(|module| module.personal_data()).collect(),
    )));
    if services.get::<Broadcast>().is_none() {
        services.insert(Broadcast::default());
    }
    for module in modules {
        module.init(env, &mut services)?;
    }
    if services.get::<mail::MailerService>().is_none() {
        services.insert(mail::fallback(config.environment).ok_or(StartupError::MissingService("mailer"))?);
    }
    Ok(AppState {
        db,
        jobs: Jobs::new(modules.iter().flat_map(|module| module.jobs()))?,
        config: Arc::new(config),
        services: Arc::new(services),
    })
}

pub async fn serve(config: Config, env: &Env, modules: &[Box<dyn Module>]) -> Result<(), StartupError> {
    let metrics = telemetry::init_metrics()?;
    let db = db::connect(&config).await?;
    let vault_db = db::connect_vault(&config, &db).await?;
    let state = assemble(config, env, db, vault_db, modules, Services::default())?;
    let (stop, stopped) = watch::channel(false);
    let (stop_watchers, watchers_stopped) = watch::channel(false);

    let metrics_router = Router::new().route("/metrics", get(move || async move { metrics.render() }));
    let metrics_listener = TcpListener::bind(state.config.metrics_addr).await?;
    let metrics_server = axum::serve(metrics_listener, metrics_router)
        .with_graceful_shutdown(wait(stopped.clone()))
        .into_future();

    let app = http::router(state.clone(), modules).into_make_service_with_connect_info::<SocketAddr>();
    let listener = TcpListener::bind(state.config.http_addr).await?;
    tracing::info!(addr = %state.config.http_addr, "listening");
    let http_server = axum::serve(listener, app).with_graceful_shutdown(wait(stopped.clone())).into_future();

    let shreds = state.vault().map_err(|_| StartupError::MissingService("vault"))?.clone();
    let mut shreds = tokio::spawn(shreds.watch_shreds(watchers_stopped.clone()));
    let broadcast =
        state.service::<Broadcast>().map_err(|_| StartupError::MissingService("broadcast"))?.clone();
    let mut broadcast = tokio::spawn(broadcast.run(state.db.clone(), watchers_stopped));
    let mut worker = tokio::spawn(jobs::run_worker(state, stopped));
    let mut servers = tokio::spawn(async move { tokio::try_join!(http_server, metrics_server) });

    let failure = tokio::select! {
        () = terminated() => None,
        result = &mut worker => Some(format!("job worker stopped: {result:?}")),
        result = &mut servers => Some(format!("server stopped: {result:?}")),
        result = &mut shreds => Some(format!("vault key watcher stopped: {result:?}")),
        result = &mut broadcast => Some(format!("cache broadcast stopped: {result:?}")),
    };
    let _ = stop.send(true);
    if let Some(reason) = failure {
        worker.abort();
        servers.abort();
        shreds.abort();
        broadcast.abort();
        return Err(StartupError::Stopped(reason));
    }
    tracing::info!("shutting down");
    let drained = timeout(SHUTDOWN_GRACE, async { (servers.await, worker.await) }).await;
    let _ = stop_watchers.send(true);
    let _ = timeout(Duration::from_secs(5), async { (broadcast.await, shreds.await) }).await;
    match drained {
        Ok((Ok(Err(error)), _)) => return Err(error.into()),
        Ok((_, Ok(Err(error)))) => return Err(error.into()),
        Err(_) => tracing::warn!("shutdown grace period exceeded"),
        Ok(_) => {}
    }
    Ok(())
}

async fn wait(mut stopped: watch::Receiver<bool>) {
    let _ = stopped.wait_for(|stopped| *stopped).await;
}

async fn terminated() {
    let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
