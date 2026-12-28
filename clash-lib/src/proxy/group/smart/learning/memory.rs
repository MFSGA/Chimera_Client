//! One lifecycle owner per runtime. The controller parks and restores lanes
//! on network changes, checkpoints dirty histories and drains the last write
//! before a committed reload or shutdown. No scheduler per Smart group.
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Mutex, task::JoinHandle, time::Instant};
use tracing::warn;

use super::{
    super::{Handler, Lane},
    identity::{Scope, environment, primary_kind},
    state::{Clock, SmartStateData},
};
use crate::{
    app::{
        network::NetworkSnapshot,
        remote_content_manager::providers::fetcher::write_cache_atomically,
    },
    proxy::{AnyOutboundHandler, utils::OutboundHandlerRegistry},
    session::Network,
};

const MAX_BYTES: u64 = 1024 * 1024;
const CHECKPOINT: Duration = Duration::from_secs(30);
const PROVIDER_WAIT: Duration = Duration::from_millis(100);

fn read(path: &Path) -> io::Result<SmartStateData> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Default::default());
        }
        Err(e) => return Err(e),
    };
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let saved: SmartStateData =
        serde_json::from_slice(&bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    if !saved.valid() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(saved)
}

fn write(path: &Path, data: &SmartStateData) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let bytes = serde_json::to_vec(data).map_err(io::Error::other)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    write_cache_atomically(path, &bytes)
}

#[derive(Default)]
struct Bank {
    anchor: Clock,
    data: SmartStateData,
    file: Option<PathBuf>,
    started: bool,
    loaded: bool,
    dirty: bool,
    write_failed: Arc<AtomicBool>,
    writer: Option<JoinHandle<io::Result<()>>>,
    last_check: Option<Instant>,
}

impl Bank {
    async fn load(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        let Some(file) = self.file.clone() else {
            return;
        };
        match tokio::task::spawn_blocking(move || read(&file)).await {
            Ok(Ok(data)) => self.data = data,
            _ => {
                // Preserve an unreadable or newer cache. Do not echo content,
                // serde errors or the working directory to logs.
                self.file = None;
                warn!("Smart history unavailable, using memory only");
            }
        }
    }

    async fn finish_write(&mut self) {
        if let Some(task) = self.writer.take()
            && !matches!(task.await, Ok(Ok(())))
        {
            self.write_failed.store(true, Ordering::Release);
            warn!("Smart history write failed");
            self.dirty = true;
        }
    }
}

pub(crate) struct Memory {
    groups: Vec<AnyOutboundHandler>,
    enabled: bool,
    interrupted: AtomicBool,
    bank: Mutex<Bank>,
}

pub(crate) struct Prepared<'a> {
    lanes: Vec<(&'a Handler, Arc<Lane>, Arc<Lane>)>,
}

impl Prepared<'_> {
    pub(crate) fn install(self) {
        for (handler, tcp, udp) in self.lanes {
            handler.tcp.store(tcp);
            handler.udp.store(udp);
        }
    }
}

impl Memory {
    // A reload candidate must neither open the active file nor arm writes.
    pub(crate) async fn new(
        registry: &OutboundHandlerRegistry,
        names: &[String],
        cwd: &Path,
        enabled: bool,
    ) -> Option<Arc<Self>> {
        // Resolve only configured groups. A large subscription without a
        // Smart group must not incur a registry walk or a history task.
        if names.is_empty() {
            return None;
        }
        let registry = registry.read().await;
        let groups = names
            .iter()
            .filter_map(|name| registry.get(name))
            .filter(|h| {
                h.try_as_group_handler()
                    .and_then(|g| g.as_smart())
                    .is_some()
            })
            .cloned()
            .collect::<Vec<_>>();
        if groups.is_empty() {
            return None;
        }
        Some(Arc::new(Self {
            groups,
            enabled,
            interrupted: AtomicBool::new(false),
            bank: Mutex::new(Bank {
                file: enabled.then(|| cwd.join("smart-stats.json")),
                ..Default::default()
            }),
        }))
    }

    fn handlers(&self) -> impl Iterator<Item = &Handler> {
        self.groups
            .iter()
            .filter_map(|h| h.try_as_group_handler()?.as_smart())
    }

    // Old TCP completions and late UDP replies own detached lanes. No in-flight
    // ticket can write to a restored window, even when we return to the same LAN.
    pub(crate) async fn suspend(&self) {
        self.park(None, false).await;
    }

    // The manual sampler can already be on B while the observer still has
    // A installed. Clear only the requested network, even before first use.
    // With no reliable sample, detach live lanes and retain identified history.
    pub(crate) async fn reset(&self, snapshot: Option<&NetworkSnapshot>) {
        self.park(snapshot, true).await;
    }

    async fn park(&self, reset: Option<&NetworkSnapshot>, manual: bool) {
        let mut bank = self.bank.lock().await;
        let forgotten = if let Some(env) = reset.and_then(environment) {
            bank.load().await;
            let key = env.key(bank.data.salt);
            bank.dirty |= bank.data.forget(key);
            Some(key)
        } else {
            None
        };
        let clock = bank.anchor.current();
        for handler in self.handlers() {
            for slot in [&handler.tcp, &handler.udp] {
                let history = &slot.swap(Arc::default()).history;
                if let Some(scope) = history.scope
                    && Some(scope.environment) != forgotten
                    && bank.data.save(history, clock)
                {
                    bank.dirty = true;
                }
            }
        }
        if bank.dirty {
            bank.data.prune(clock);
        }
        // All groups in this runtime share the manager. Keep initial
        // startup probes, but fence results on every subsequent transition.
        if (bank.started || manual)
            && let Some(first) = self.handlers().next()
        {
            first.proxy_manager.invalidate_smart_probes().await;
        }
        bank.started = true;
    }

    pub(crate) async fn interrupt(&self) {
        if !self.interrupted.swap(true, Ordering::AcqRel) {
            self.suspend().await;
        }
    }

    pub(crate) async fn observe_stable(&self, snapshot: &NetworkSnapshot) {
        if self.interrupted.load(Ordering::Acquire) {
            self.suspend().await;
            if let Some(restored) = self.prepare(snapshot).await {
                restored.install();
            }
        } else if let Some(handler) = self.handlers().next()
            && let Some(kind) = &handler.tcp.load().context.primary
        {
            // Link classification is diagnostic metadata, excluded from
            // snapshot equality. Both transports and all groups share it.
            let latest = primary_kind(snapshot);
            let mut current = kind.lock().unwrap_or_else(|e| e.into_inner());
            if *current != latest {
                *current = latest;
            }
        }
    }

    pub(crate) async fn prepare(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> Option<Prepared<'_>> {
        let mut bank = self.bank.lock().await;
        self.interrupted.store(false, Ordering::Release);
        let env = environment(snapshot)?;
        bank.load().await;
        let env = env.key(bank.data.salt);
        let clock = bank.anchor.current();
        if bank.data.prune(clock) {
            bank.dirty = true;
        }
        // A provider may be refreshing its subscription. One budget for the
        // entire runtime, never a separate wait per group or transport.
        let context = super::Context {
            primary: Some(Arc::new(std::sync::Mutex::new(primary_kind(snapshot)))),
            enabled: self.enabled,
            write_failed: bank.file.as_ref().map(|_| bank.write_failed.clone()),
        };
        let deadline = Instant::now() + PROVIDER_WAIT;
        let mut lanes = Vec::with_capacity(self.groups.len());
        for handler in self.handlers() {
            let tcp = Scope::new(env, handler, Network::Tcp);
            let udp = Scope::new(env, handler, Network::Udp);
            let proxies = if Instant::now() < deadline
                && (bank.data.has_lane(tcp) || bank.data.has_lane(udp))
            {
                tokio::time::timeout_at(deadline, handler.get_proxies(false))
                    .await
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut lane = |scope| {
                Arc::new(Lane {
                    context: context.clone(),
                    history: Arc::new(bank.data.history(scope, &proxies, clock)),
                    ..Default::default()
                })
            };
            lanes.push((handler, lane(tcp), lane(udp)));
        }
        Some(Prepared { lanes })
    }

    // Adapted from clash-rs 624b4265 profile::ThreadSafeCacheFile::flush.
    // Keep one ordered writer, stage off the executor, restore dirty after
    // failed writes. No synchronous history lock spans an await or disk IO.
    pub(crate) async fn checkpoint(&self, drain: bool) {
        let mut bank = self.bank.lock().await;
        if bank.file.is_none() || !bank.loaded {
            return;
        }
        if !drain
            && (bank.last_check.is_some_and(|t| t.elapsed() < CHECKPOINT)
                || bank.writer.as_ref().is_some_and(|task| !task.is_finished()))
        {
            return;
        }
        bank.finish_write().await;
        bank.last_check = Some(Instant::now());
        let clock = bank.anchor.current();
        for handler in self.handlers() {
            for slot in [&handler.tcp, &handler.udp] {
                if bank.data.save(&slot.load().history, clock) {
                    bank.dirty = true;
                }
            }
        }
        if bank.data.prune(clock) {
            bank.dirty = true;
        }
        if std::mem::take(&mut bank.dirty)
            && let Some(path) = bank.file.clone()
        {
            let saved = bank.data.clone();
            let failed = bank.write_failed.clone();
            bank.writer = Some(tokio::task::spawn_blocking(move || {
                let result = write(&path, &saved);
                failed.store(result.is_err(), Ordering::Release);
                result
            }));
        }
        if drain {
            bank.finish_write().await;
        }
    }
}

#[cfg(test)]
mod tests;
