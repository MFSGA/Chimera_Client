use std::sync::Arc;

use tokio::sync::broadcast::Sender;

use crate::app::{dispatcher::StatisticsManager, logging::LogEvent};

mod handlers;
mod ipc;
#[cfg(feature = "mcp")]
mod mcp;
mod middlewares;
mod runner;
mod websocket;

#[cfg(feature = "dashboard")]
mod embedded_dashboard;

pub(crate) use handlers::probes::ProbePolicy;
pub use runner::ApiRunner;

pub struct AppState {
    pub log_source_tx: Sender<LogEvent>,
    pub statistics_manager: Arc<StatisticsManager>,
}
