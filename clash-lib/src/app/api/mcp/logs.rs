// Adapted from clash-rs 54577e31 mcp/logs.rs (Apache-2.0).
// Keep only severity, receipt time and a fixed category. Never retain message text.
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use axum::{Json, Router, routing::get};
use serde::Serialize;
use tokio::sync::broadcast::{Sender, error::RecvError};
use tokio_util::sync::CancellationToken;

use crate::{app::logging::LogEvent, config::def::LogLevel};

const CAP: usize = 128;
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Line {
    received_at_ms: i64,
    level: LogLevel,
    category: &'static str,
}

#[derive(Default, Serialize, Clone)]
struct Buffer {
    skipped: u64,
    lines: VecDeque<Line>,
}

impl Buffer {
    fn push(&mut self, event: LogEvent) -> Option<&'static str> {
        if !matches!(event.level, LogLevel::Warning | LogLevel::Error) {
            return None;
        }
        let prefix = event
            .msg
            .get(..event.msg.floor_char_boundary(512))
            .unwrap_or_default();
        let text = prefix.to_ascii_lowercase();
        let category = [
            "dns",
            "tls",
            "tun",
            "timeout",
            "proxy",
            "route",
            "connection",
        ]
        .into_iter()
        .find(|tag| text.contains(tag))
        .unwrap_or("other");
        if self.lines.len() >= CAP {
            self.lines.pop_front();
        }
        self.lines.push_back(Line {
            received_at_ms: chrono::Utc::now().timestamp_millis(),
            level: event.level,
            category,
        });
        Some(category)
    }
}

pub(in crate::app::api) fn routes(
    source: &Sender<LogEvent>,
    cancel: CancellationToken,
    monitor: Arc<super::monitor::Monitor>,
) -> Router {
    let buf = Arc::new(Mutex::new(Buffer::default()));
    let weak = Arc::downgrade(&buf);
    let mut rx = source.subscribe();
    tokio::spawn(async move {
        loop {
            let event = tokio::select! {
                _=cancel.cancelled()=>break,
                event=rx.recv()=>event,
            };
            let Some(buffer) = weak.upgrade() else { break };
            let mut state = buffer.lock().unwrap_or_else(|e| e.into_inner());
            match event {
                Ok(event) => {
                    if let Some(category) = state.push(event) {
                        drop(state);
                        monitor.warning(category);
                    }
                }
                Err(RecvError::Lagged(n)) => {
                    state.skipped = state.skipped.saturating_add(n)
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
    let snapshot = move || async move {
        Json(buf.lock().unwrap_or_else(|e| e.into_inner()).clone())
    };
    Router::new().route("/__mcp/logs", get(snapshot))
}

#[test]
fn mcp_log_buffer_is_bounded_and_never_returns_payloads() {
    let mut buf = Buffer::default();
    for _ in 0..CAP + 3 {
        buf.push(LogEvent {
            level: LogLevel::Warning,
            msg: "TLS auth_url=private-secret".into(),
        });
    }
    buf.push(LogEvent {
        level: LogLevel::Info,
        msg: "private-secret".into(),
    });
    assert_eq!(buf.lines.len(), CAP);
    assert!(buf.lines.iter().all(|line| line.category == "tls"));
    assert!(
        !serde_json::to_string(&buf)
            .unwrap()
            .contains("private-secret")
    );
}
