//! Belay daemon internals.

#![forbid(unsafe_code)]

pub mod dispatch;
pub mod ipc;
pub mod notify;
pub mod watches;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use belay_core::agent::{load_agents, AgentConfig};
use belay_core::audit::AuditLog;
use belay_core::config::Config;
use belay_core::event::EventHub;
use belay_core::job::JobManager;
use belay_core::policy::Policy;
use belay_core::projects::Projects;
use belay_core::session::SessionManager;
use belay_core::store::Store;
use notify::Notifier;
use tracing::info;

/// Shared daemon state.
pub struct App {
    /// Configuration.
    pub config: Arc<Config>,
    /// Loaded policy.
    pub policy: Arc<Policy>,
    /// SQLite store.
    pub store: Arc<Store>,
    /// Audit chain.
    pub audit: Arc<AuditLog>,
    /// Event journal.
    pub events: Arc<EventHub>,
    /// Session manager.
    pub sessions: Arc<SessionManager>,
    /// Job manager.
    pub jobs: Arc<JobManager>,
    /// Project registry.
    pub projects: Arc<Projects>,
    /// Notification channels.
    pub notifier: Arc<Notifier>,
    /// Agent definitions.
    pub agents: Arc<HashMap<String, AgentConfig>>,
}

/// Load state, recover work, bind the socket, and serve until shutdown.
pub async fn run(config: Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(config.sessions_dir())?;
    std::fs::create_dir_all(config.jobs_dir())?;
    if let Some(parent) = config.audit_path().parent() {
        std::fs::create_dir_all(parent)?;
    }

    let policy = Policy::load(config.policy_path()).context("cannot load policy")?;
    let store = Arc::new(Store::open(config.state_db_path()).context("cannot open state db")?);
    let audit = Arc::new(AuditLog::open(config.audit_path()).context("cannot open audit log")?);
    let events = Arc::new(EventHub::new(Arc::clone(&store), "local"));
    let agents = load_agents(config.agents_dir()).context("cannot load agent definitions")?;
    let projects =
        Projects::load(config.projects_path(), &policy).context("cannot load projects registry")?;
    let config = Arc::new(config);
    let policy = Arc::new(policy);
    let notifier = Arc::new(Notifier::new(config.notify.clone()));

    let sessions = Arc::new(SessionManager::new(
        Arc::clone(&store),
        Arc::clone(&config),
        Arc::clone(&policy),
        Arc::clone(&events),
        agents.clone(),
    ));
    let jobs = Arc::new(JobManager::new(
        Arc::clone(&store),
        Arc::clone(&config),
        Arc::clone(&policy),
        Arc::clone(&events),
    ));
    let app = Arc::new(App {
        config: Arc::clone(&config),
        policy,
        store: Arc::clone(&store),
        audit,
        events: Arc::clone(&events),
        sessions: Arc::clone(&sessions),
        jobs: Arc::clone(&jobs),
        projects: Arc::new(projects),
        notifier: Arc::clone(&notifier),
        agents: Arc::new(agents),
    });

    jobs.recover()
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    sessions
        .reconcile_after_restart()
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let _detector = sessions.clone().spawn_detector();
    let _tmux = sessions.clone().spawn_tmux_watcher();
    let _watches = watches::spawn(Arc::clone(&app));

    let mut notifications = events.subscribe();
    let notifier_task = notifier.clone();
    tokio::spawn(async move {
        while let Ok(event) = notifications.recv().await {
            notify::forward_event(&notifier_task, &event).await;
        }
    });
    notifier
        .clone()
        .spawn_telegram_poller(Arc::clone(&store), Arc::clone(&events));

    let socket_path = config.daemon.socket.clone();
    prepare_socket(&socket_path)?;
    let listener = tokio::net::UnixListener::bind(&socket_path)
        .with_context(|| format!("cannot bind {}", socket_path.display()))?;
    let mode = std::fs::metadata(&socket_path)?.permissions().mode();
    std::fs::set_permissions(
        &socket_path,
        std::fs::Permissions::from_mode((mode & 0o770) | 0o660),
    )?;
    info!(path = %socket_path.display(), "belayd listening");

    tokio::select! {
        result = ipc::serve(Arc::clone(&app), listener) => {
            result.context("IPC server failed")?;
        }
        _ = shutdown_signal() => {
            info!("shutting down");
        }
    }
    let _ = std::fs::remove_file(&socket_path);
    Ok(())
}

fn prepare_socket(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
