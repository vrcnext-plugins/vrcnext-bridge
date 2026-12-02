//! Wiring: turn a [`Config`] into a populated [`ServiceRegistry`], and say out loud what came up.
//!
//! This is the only place that knows which concrete services, sinks and approvers exist.
//! Registering a new capability means adding it here and nowhere else.

use std::sync::Arc;

use anyhow::{Context as _, Result};
use vrcnext_bridge_core::logs::{LogService, LogWriter, NullLogWriter};
use vrcnext_bridge_core::notify::{NotifyService, SinkSet};
use vrcnext_bridge_core::{
    Approver, DevApprover, NullApprover, OscService, Paths, Pusher, RemoteService, Service,
    ServiceRegistry,
};
use vrcnext_bridge_plugins::{
    Builder, EsbuildBuilder, Git, GixGit, HttpService, PluginsService, SqlService, StateService,
    StateStore,
};
use vrcnext_bridge_sinks::WayvrSink;

use crate::config::{Config, SinkChoice};
use crate::logfile::FileLogWriter;

/// Everything the transport needs: the services, plus the log sink it shares with the stream.
pub(crate) struct Wiring {
    pub(crate) services: ServiceRegistry,
    pub(crate) log_writer: Arc<dyn LogWriter>,
}

/// Build every service this bridge will offer. `pusher` is how they reach the page;
/// `bridge_port` is the port the bridge is actually bound to, which outbound refuses on this
/// computer.
///
/// # Errors
///
/// Fails if the state file exists but cannot be read: it holds the user's plugin settings, and
/// starting without it would let the next write silently replace them.
pub(crate) fn build_services(
    config: &Config,
    paths: &Paths,
    pusher: Arc<dyn Pusher>,
    bridge_port: u16,
) -> Result<Wiring> {
    let log_writer = build_log_writer(config);
    let state =
        Arc::new(StateStore::open(paths.state_file()).context("cannot open the state store")?);
    let approver = build_approver(config.dev);
    let builder = Arc::new(EsbuildBuilder::new(paths.clone(), Arc::clone(&pusher)));
    let plugins = PluginsService::new(
        paths.clone(),
        (
            Arc::new(GixGit) as Arc<dyn Git>,
            builder as Arc<dyn Builder>,
            Arc::clone(&state),
        ),
        Arc::clone(&pusher),
        approver,
    );

    let mut registry = ServiceRegistry::new();
    if config.dev {
        registry.register(Arc::new(RemoteService::new(Arc::clone(&pusher))) as Arc<dyn Service>);
    }
    // Registered everywhere, not only where VRCNext's own OSC is missing: the page decides which
    // of the two to use, and a bridge that hid the service would make that undiscoverable.
    registry.register(Arc::new(OscService::new(pusher)) as Arc<dyn Service>);
    registry.register(Arc::new(NotifyService::new(build_sinks(config))) as Arc<dyn Service>);
    registry.register(Arc::new(LogService::new(Arc::clone(&log_writer))) as Arc<dyn Service>);
    registry.register(Arc::new(StateService::new(state)) as Arc<dyn Service>);
    // Told the bridge's own port, so no `allowLocal` request can be pointed back at it.
    registry.register(Arc::new(HttpService::with_bridge_port(bridge_port)) as Arc<dyn Service>);
    // Registered whether or not VRCNext's databases are there: a missing file is an answer the
    // page can act on, and hiding the service would make the whole capability undiscoverable on a
    // machine where VRCNext simply has not written one yet.
    registry.register(
        Arc::new(SqlService::new(paths.vrcnext_config().to_path_buf())) as Arc<dyn Service>,
    );
    registry.register(Arc::new(plugins) as Arc<dyn Service>);

    Ok(Wiring {
        services: registry,
        log_writer,
    })
}

/// The native confirmation prompt for this platform, or none.
///
/// None is not fatal: the daemon still serves state, notifications and builds. It is loud in
/// the banner, because every install will be refused until the user runs the bridge somewhere
/// a prompt can appear.
///
/// `dev` replaces the question with [`DevApprover`]: nothing is asked, every skipped prompt is
/// announced as a plain notification, and the banner says so. Only `--dev` may do that, because
/// it hands anything that can reach the loopback API the right to put code in the page.
#[cfg(unix)]
fn build_approver(dev: bool) -> Arc<dyn Approver> {
    match vrcnext_bridge_sinks::FreedesktopApprover::connect() {
        Ok(approver) if dev => Arc::new(DevApprover::new(move |request| {
            if let Err(error) = approver.announce(request) {
                log::warn!("could not announce the skipped confirmation: {error}");
            }
        })),
        Ok(approver) => Arc::new(approver),
        Err(error) => {
            log::warn!("no session bus for confirmation prompts: {error}");
            // Still nothing to ask under --dev, but now nothing to announce either; the warning
            // above and the banner are the whole record.
            if dev {
                Arc::new(DevApprover::new(|_| {}))
            } else {
                Arc::new(NullApprover)
            }
        }
    }
}

#[cfg(windows)]
fn build_approver(dev: bool) -> Arc<dyn Approver> {
    if dev {
        // No session bus to announce on; the warning in `DevApprover::approve` is the record.
        return Arc::new(DevApprover::new(|_| {}));
    }
    Arc::new(vrcnext_bridge_win::MessageBoxApprover)
}

#[cfg(not(any(unix, windows)))]
fn build_approver(dev: bool) -> Arc<dyn Approver> {
    if dev {
        return Arc::new(DevApprover::new(|_| {}));
    }
    Arc::new(NullApprover)
}

/// Open the log file, or fall back to discarding.
///
/// A log file that cannot be opened must not stop the daemon: notifications are the primary job,
/// and losing diagnostics is not worth refusing to start over. It is logged loudly instead.
fn build_log_writer(config: &Config) -> Arc<dyn LogWriter> {
    if config.no_log_capture {
        log::info!("plugin log capture disabled by --no-log-capture");
        return Arc::new(NullLogWriter);
    }

    match FileLogWriter::open(config.log_file.clone(), Some(config.log_max_bytes)) {
        Ok(writer) => Arc::new(writer),
        Err(error) => {
            log::error!("plugin log capture unavailable: {error:#}");
            Arc::new(NullLogWriter)
        }
    }
}

/// Bring up the requested sinks.
///
/// A sink that fails to start is logged and skipped rather than being fatal: no session bus is a
/// perfectly ordinary state, and a user who wants VR notifications should not be blocked by the
/// desktop route being unavailable. If *nothing* starts, the daemon still runs and `notify/send`
/// answers 503 — an honest "I cannot do this" beats a silent success.
fn build_sinks(config: &Config) -> SinkSet {
    let mut sinks = SinkSet::new();

    for choice in config.requested_sinks() {
        match choice {
            SinkChoice::Wayvr => match WayvrSink::bind(config.wayvr_addr) {
                Ok(sink) => sinks.register(Arc::new(sink)),
                Err(error) => log::warn!("wayvr sink unavailable: {error}"),
            },
            #[cfg(unix)]
            SinkChoice::Freedesktop => match vrcnext_bridge_sinks::FreedesktopSink::connect() {
                Ok(sink) => sinks.register(Arc::new(sink)),
                Err(error) => log::warn!("freedesktop sink unavailable: {error}"),
            },
        }
    }
    sinks
}

/// Log exactly what is running: which services, which sinks, where the data lives, how installs
/// are confirmed, and where the pairing token is.
///
/// Deliberately explicit. A bridge that silently came up with zero sinks, or with no way to
/// confirm an install, is the kind of thing someone should see in the first ten lines of output
/// rather than discover later. The token itself is **not** logged: this output goes to the
/// systemd journal and to log files that are kept and shared far more freely than a `0600` file,
/// and the token is everything the bridge can do. The banner says how to get it instead.
pub(crate) fn log_banner(config: &Config, paths: &Paths, services: &ServiceRegistry) {
    log::info!("vrcnext-bridge {}", crate::VERSION);
    log::info!("data directory: {}", paths.root().display());
    log::info!("theme directory: {}", paths.theme_dir().display());
    log::info!(
        "pairing token: in {} (run `vrcnext-bridge --print-token` and paste it into the Plugins tab)",
        paths.token_file().display()
    );

    for service in services.services() {
        log::info!("service `{}`: {}", service.name(), service.summary());
    }

    let described = services.describe();
    log_sinks(&described);

    match described
        .get("plugins")
        .and_then(|plugins| plugins.get("confirmation"))
        .and_then(serde_json::Value::as_str)
    {
        Some(prompt) if prompt.starts_with("none") => {
            log::warn!("confirmation prompt: {prompt}");
        }
        Some(prompt) => log::info!("confirmation prompt: {prompt}"),
        None => {}
    }

    if let Some(logs) = described
        .get("logs")
        .and_then(|logs| logs.get("location"))
        .and_then(serde_json::Value::as_str)
    {
        log::info!("plugin logs: {logs}");
    }

    if config.dev {
        log::warn!(
            "developer mode: ENABLED (--dev). Anyone holding the pairing token can call every \
             service over POST /v1/<service>/<method> and run arbitrary JavaScript inside the \
             VRCNext page through POST /v1/remote/eval, with all of the page's access: your \
             VRChat session, installed plugins and their data. Installing, updating and removing \
             plugins is not confirmed either — every prompt is skipped and only announced. Turn \
             it off unless you are developing."
        );
    } else {
        log::info!("developer mode: off; only the socket and /v1/health are served");
    }

    if config.allow_origins.is_empty() {
        log::info!("origins: loopback only");
    } else {
        log::warn!(
            "origins: loopback, plus {} explicitly allowed: {}",
            config.allow_origins.len(),
            config.allow_origins.join(", ")
        );
    }
    log::info!(
        "rate limit: {}/s, burst {}, {} worker threads",
        config.rate,
        config.burst,
        config.worker_threads()
    );
}

fn log_sinks(described: &serde_json::Value) {
    let Some(targets) = described
        .get("notify")
        .and_then(|notify| notify.get("targets"))
        .and_then(|targets| targets.as_array())
    else {
        return;
    };
    if targets.is_empty() {
        log::warn!("no notification sinks started; notify/send will answer 503");
    }
    for target in targets {
        let name = target.get("name").and_then(|v| v.as_str()).unwrap_or("?");
        let description = target
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("?");
        let health = target.get("health").and_then(|v| v.as_str()).unwrap_or("?");
        log::info!("  sink `{name}` [{health}] — {description}");
    }
}
