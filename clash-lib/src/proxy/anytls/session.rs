//! An AnyTLS session: one authenticated connection that carries streams.

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{BufMut, BytesMut};

use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::Mutex as AsyncMutex,
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{debug, warn};

#[cfg(test)]
use super::padding::DEFAULT_SCHEME;
use super::{
    framing::{
        CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH,
        CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK,
        CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, FRAME_HEADER_LEN, encode_frame,
        put_frame_header, read_frame,
    },
    padding::{Chunk, PaddingScheme},
};
use crate::{
    common::io::Guarded,
    proxy::{AnyStream, utils::NetworkPoolContext},
    session::SocksAddr,
};

/// How long a reused session may take to acknowledge a stream.
const SYNACK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a send may go on after either endpoint ends its stream, and how
/// long a stream may hold up the others.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// The scheme for new sessions. The server may replace it.
#[derive(Default)]
pub(super) struct CurrentPadding(Mutex<Arc<PaddingScheme>>);

impl CurrentPadding {
    pub(super) fn get(&self) -> Arc<PaddingScheme> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, scheme: PaddingScheme) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(scheme);
    }
}

struct Writer {
    io: WriteHalf<AnyStream>,
    padding: Arc<PaddingScheme>,
    /// Packets sent, including the authentication.
    packets: u32,
}

impl Writer {
    /// Sends whole frames as one packet, split and padded by the scheme.
    async fn send(&mut self, mut payload: &[u8]) -> io::Result<()> {
        let chunks = self.padding.chunks(self.packets);
        self.packets = self.packets.saturating_add(1);
        for chunk in chunks {
            let size = match chunk {
                Chunk::Check if payload.is_empty() => return Ok(()),
                Chunk::Check => continue,
                Chunk::Size(size) => size as usize,
            };
            if payload.len() > size {
                let (head, rest) = payload.split_at(size);
                self.write_record(head).await?;
                payload = rest;
                continue;
            }
            // A packet with no payload is `size` zeros plus the header, as in
            // anytls-go.
            let waste = if payload.is_empty() {
                size
            } else {
                size.saturating_sub(payload.len() + FRAME_HEADER_LEN)
            };
            let mut record = BytesMut::from(payload);
            if waste > 0 {
                record.extend_from_slice(&encode_frame(
                    CMD_WASTE,
                    0,
                    &vec![0; waste],
                )?);
            }
            self.write_record(&record).await?;
            payload = &[];
        }
        if payload.is_empty() {
            return Ok(());
        }
        self.write_record(payload).await
    }

    /// One write is one TLS record.
    async fn write_record(&mut self, record: &[u8]) -> io::Result<()> {
        self.io.write_all(record).await?;
        self.io.flush().await
    }
}

#[derive(Clone)]
struct StreamSlot {
    app: Arc<AsyncMutex<WriteHalf<DuplexStream>>>,
    /// The peer has reacted to the stream.
    answered: Arc<AtomicBool>,
    done: CancellationToken,
    /// Also signals local drop, so a pending send can drain with a deadline.
    app_dropped: CancellationToken,
}

struct Shared {
    name: String,
    writer: AsyncMutex<Writer>,
    streams: Mutex<HashMap<u32, StreamSlot>>,
    /// From the settings of the peer.
    peer_version: OnceLock<u32>,
    /// A heartbeat reply is waiting to be sent.
    heartbeat: AtomicBool,
    closed: CancellationToken,
}

enum Role {
    /// Takes padding schemes from the server.
    Client(Arc<CurrentPadding>),
    /// Passes on the streams that the client opens. False ends the session.
    #[cfg(test)]
    Server(Box<dyn Fn(AnyStream) -> bool + Send + Sync>),
}

/// The value of `key` in a settings frame.
fn setting<'a>(settings: &'a str, key: &str) -> Option<&'a str> {
    settings
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(name, value)| (name == key).then_some(value))
}

impl Shared {
    fn new(name: &str, writer: Writer) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_owned(),
            writer: AsyncMutex::new(writer),
            streams: Default::default(),
            peer_version: OnceLock::new(),
            heartbeat: AtomicBool::new(false),
            closed: CancellationToken::new(),
        })
    }

    /// Handles what the peer sends until the session ends.
    async fn run(self: &Arc<Self>, remote: ReadHalf<AnyStream>, role: &Role) {
        tokio::select! {
            _ = self.closed.cancelled() => {}
            result = self.read_frames(remote, role) => {
                if let Err(err) = result {
                    debug!("anytls {} session ended: {err}", self.name);
                }
            }
        }
        self.closed.cancel();
        self.streams().clear();
    }

    fn peer_is_v2(&self) -> bool {
        self.peer_version.get().is_some_and(|version| *version >= 2)
    }

    fn set_peer_version(&self, settings: &str) {
        let version = setting(settings, "v").and_then(|v| v.parse().ok());
        // Only the first settings count.
        let _ = self.peer_version.set(version.unwrap_or(1));
    }

    /// Adds a stream. Returns the app's end, and what `forward` reads.
    fn add_stream(
        &self,
        id: u32,
    ) -> (AnyStream, ReadHalf<DuplexStream>, StreamSlot) {
        let (app, relay) = tokio::io::duplex(super::Handler::DUPLEX_BUFFER_SIZE);
        let (relay_read, relay_write) = tokio::io::split(relay);
        let done = self.closed.child_token();
        let app_dropped = done.child_token();
        let app = Guarded::new(app, app_dropped.clone().drop_guard());
        let slot = StreamSlot {
            app: Arc::new(AsyncMutex::new(relay_write)),
            answered: Default::default(),
            done,
            app_dropped,
        };
        self.streams().insert(id, slot.clone());
        (Box::new(app), relay_read, slot)
    }

    fn streams(&self) -> MutexGuard<'_, HashMap<u32, StreamSlot>> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn end_stream(&self, id: u32) {
        if let Some(slot) = self.streams().remove(&id) {
            slot.answered.store(true, Ordering::Relaxed);
            slot.done.cancel();
        }
    }

    async fn send(&self, frames: &[u8]) -> io::Result<()> {
        let write = async { self.writer.lock().await.send(frames).await };
        let result = tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
            result = write => result,
        };
        if result.is_err() {
            // Part of a frame may be on the wire.
            self.closed.cancel();
        }
        result
    }

    /// Closes the session if sending takes longer than `limit`.
    async fn send_within(&self, limit: Duration, frames: &[u8]) -> io::Result<()> {
        let sent = tokio::time::timeout(limit, self.send(frames)).await;
        if sent.is_err() {
            self.closed.cancel();
        }
        sent?
    }

    /// Sends for a stream. Closes the session if this is still stuck long
    /// after the stream's end.
    async fn send_for(
        &self,
        done: &CancellationToken,
        frames: &[u8],
    ) -> io::Result<()> {
        tokio::select! {
            biased;
            result = self.send(frames) => result,
            _ = async {
                done.cancelled().await;
                tokio::time::sleep(STALL_TIMEOUT).await;
            } => {
                self.closed.cancel();
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }

    async fn read_frames(
        self: &Arc<Self>,
        mut remote: ReadHalf<AnyStream>,
        role: &Role,
    ) -> io::Result<()> {
        loop {
            let (cmd, id, data) = read_frame(&mut remote).await?;
            match cmd {
                CMD_PSH => self.deliver(id, &data).await?,
                CMD_FIN => self.end_stream(id),
                CMD_ALERT => {
                    warn!(
                        "anytls {} alert: {}",
                        self.name,
                        String::from_utf8_lossy(&data)
                    );
                    return Ok(());
                }
                // Requests that come while a reply waits get no other one.
                CMD_HEART_REQUEST
                    if !self.heartbeat.swap(true, Ordering::Relaxed) =>
                {
                    // Not awaited: a full send buffer must not stop reading.
                    let shared = self.clone();
                    let reply = encode_frame(CMD_HEART_RESPONSE, id, &[])?;
                    tokio::spawn(async move {
                        let _ = shared.send(&reply).await;
                        shared.heartbeat.store(false, Ordering::Relaxed);
                    });
                }
                _ => match role {
                    Role::Client(padding) => {
                        self.client_frame(cmd, id, &data, padding)
                    }
                    #[cfg(test)]
                    Role::Server(accept) => {
                        if !self.server_frame(cmd, id, &data, accept).await? {
                            return Ok(());
                        }
                    }
                },
            }
        }
    }

    fn client_frame(&self, cmd: u8, id: u32, data: &[u8], padding: &CurrentPadding) {
        match cmd {
            CMD_SYNACK if data.is_empty() => {
                if let Some(slot) = self.streams().get(&id) {
                    slot.answered.store(true, Ordering::Relaxed);
                }
            }
            CMD_SYNACK => {
                debug!(
                    "anytls {} server failed to open stream {id}: {}",
                    self.name,
                    String::from_utf8_lossy(data)
                );
                self.end_stream(id);
            }
            CMD_SERVER_SETTINGS => {
                self.set_peer_version(&String::from_utf8_lossy(data));
            }
            CMD_UPDATE_PADDING_SCHEME => match PaddingScheme::parse(data) {
                Some(scheme) => padding.set(scheme),
                None => {
                    warn!("anytls {} ignores an invalid padding scheme", self.name)
                }
            },
            _ => {}
        }
    }

    /// False if the client is refused.
    #[cfg(test)]
    async fn server_frame(
        self: &Arc<Self>,
        cmd: u8,
        id: u32,
        data: &[u8],
        accept: &(dyn Fn(AnyStream) -> bool + Send + Sync),
    ) -> io::Result<bool> {
        match cmd {
            CMD_SETTINGS if self.peer_version.get().is_none() => {
                let settings = String::from_utf8_lossy(data);
                self.set_peer_version(&settings);
                let mut reply = BytesMut::new();
                let md5 = setting(&settings, "padding-md5");
                if md5.is_some_and(|md5| md5 != PaddingScheme::default().md5()) {
                    reply = encode_frame(
                        CMD_UPDATE_PADDING_SCHEME,
                        0,
                        DEFAULT_SCHEME.as_bytes(),
                    )?;
                }
                if self.peer_is_v2() {
                    reply.extend_from_slice(&encode_frame(
                        CMD_SERVER_SETTINGS,
                        0,
                        b"v=2",
                    )?);
                }
                self.send(&reply).await?;
            }
            CMD_SYN if self.peer_version.get().is_none() => {
                let reason = b"client did not send its settings";
                self.send(&encode_frame(CMD_ALERT, 0, reason)?).await?;
                return Ok(false);
            }
            CMD_SYN if !self.streams().contains_key(&id) => {
                let (app, relay_read, slot) = self.add_stream(id);
                let shared = self.clone();
                tokio::spawn(async move {
                    if let Err(err) = shared.serve_stream(id, relay_read, slot).await
                    {
                        debug!("anytls {} stream {id}: {err}", shared.name);
                    }
                    shared.end_stream(id);
                });
                return Ok(accept(app));
            }
            _ => {}
        }
        Ok(true)
    }

    #[cfg(test)]
    async fn serve_stream(
        &self,
        id: u32,
        relay_read: ReadHalf<DuplexStream>,
        slot: StreamSlot,
    ) -> io::Result<()> {
        if self.peer_is_v2() {
            // The outcome of the dial is not known here.
            self.send_within(STALL_TIMEOUT, &encode_frame(CMD_SYNACK, id, &[])?)
                .await?;
        }
        self.forward(id, relay_read, slot.done, slot.app_dropped)
            .await
    }

    /// Waits for the app, as the protocol has no flow control per stream. Ends
    /// a stream that takes nothing for too long while there are others.
    async fn deliver(self: &Arc<Self>, id: u32, mut data: &[u8]) -> io::Result<()> {
        let Some(slot) = self.streams().get(&id).cloned() else {
            return Ok(());
        };
        let mut app = slot.app.lock().await;
        while !data.is_empty() {
            let written = tokio::select! {
                biased;
                _ = slot.done.cancelled() => return Ok(()),
                written = tokio::time::timeout(STALL_TIMEOUT, app.write(data)) => written,
            };
            match written {
                Ok(Ok(n)) => data = &data[n..],
                Ok(Err(err)) => {
                    debug!("anytls {} stream {id} is gone: {err}", self.name);
                    return Ok(());
                }
                Err(_) if self.streams().len() > 1 => {
                    debug!("anytls {} stream {id} holds up the others", self.name);
                    self.end_stream(id);
                    let shared = self.clone();
                    let fin = encode_frame(CMD_FIN, id, &[])?;
                    tokio::spawn(async move {
                        let _ = shared.send_within(STALL_TIMEOUT, &fin).await;
                    });
                    return Ok(());
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    /// Forwards what the app writes until either side ends the stream.
    async fn forward(
        &self,
        id: u32,
        mut app: ReadHalf<DuplexStream>,
        done: CancellationToken,
        app_dropped: CancellationToken,
    ) -> io::Result<()> {
        // The header goes in front of the payload, to avoid a copy.
        let mut buf =
            vec![0u8; FRAME_HEADER_LEN + super::Handler::RELAY_BUFFER_SIZE];
        loop {
            let n = tokio::select! {
                biased;
                _ = done.cancelled() => return Ok(()),
                result = app.read(&mut buf[FRAME_HEADER_LEN..]) => result?,
            };
            if n == 0 {
                return self
                    .send_within(STALL_TIMEOUT, &encode_frame(CMD_FIN, id, &[])?)
                    .await;
            }
            // n <= super::Handler::RELAY_BUFFER_SIZE <= u16::MAX
            put_frame_header(&mut &mut buf[..], CMD_PSH, id, n as u16);
            self.send_for(&app_dropped, &buf[..FRAME_HEADER_LEN + n])
                .await?;
        }
    }
}

/// Serves an authenticated client over `stream` until the session ends.
/// `accept` gets each stream that the client opens, and ends the session by
/// returning false. Streams start with the destination.
#[cfg(test)]
pub(super) async fn serve(
    name: &str,
    stream: AnyStream,
    accept: impl Fn(AnyStream) -> bool + Send + Sync + 'static,
) {
    let (read, io) = tokio::io::split(stream);
    let writer = Writer {
        io,
        padding: Default::default(),
        // Only clients pad their packets.
        packets: u32::MAX,
    };
    let role = Role::Server(Box::new(accept));
    Shared::new(name, writer).run(read, &role).await;
}

/// The client's side of a session.
pub(super) struct Session {
    shared: Arc<Shared>,
    /// Grows with each session, so the pool can tell the newest.
    pub(super) seq: u64,
    pub(super) context: NetworkPoolContext,
    next_stream: AtomicU32,
    _close: DropGuard,
}

impl Session {
    /// Authenticates over `stream`, which is already encrypted.
    pub(super) async fn connect(
        name: &str,
        mut stream: AnyStream,
        password: &str,
        current_padding: Arc<CurrentPadding>,
        context: NetworkPoolContext,
    ) -> io::Result<Arc<Self>> {
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let padding = current_padding.get();
        // Servers read the authentication from one record.
        let mut auth = BytesMut::from(Sha256::digest(password).as_slice());
        let padding0 = padding.auth_padding();
        auth.put_u16(padding0);
        auth.put_bytes(0, padding0 as usize);
        stream.write_all(&auth).await?;
        stream.flush().await?;

        let (read, io) = tokio::io::split(stream);
        let writer = Writer {
            io,
            padding,
            packets: 1,
        };
        let shared = Shared::new(name, writer);
        let closed = shared.closed.clone();

        let reader = shared.clone();
        let role = Role::Client(current_padding);
        tokio::spawn(async move { reader.run(read, &role).await });

        Ok(Arc::new(Self {
            shared,
            context,
            seq: SEQ.fetch_add(1, Ordering::Relaxed),
            next_stream: AtomicU32::new(1),
            _close: closed.drop_guard(),
        }))
    }

    pub(super) fn is_closed(&self) -> bool {
        self.shared.closed.is_cancelled()
    }

    /// Version 1 servers cannot acknowledge a stream, so a dead session would
    /// go unnoticed.
    pub(super) fn is_reusable(&self) -> bool {
        !self.is_closed() && self.shared.peer_is_v2()
    }

    /// Opens a stream to `destination`. `on_end` gets the session back when
    /// the stream ends.
    pub(super) async fn open_stream(
        self: Arc<Self>,
        destination: &SocksAddr,
        on_end: impl FnOnce(Arc<Self>) + Send + 'static,
    ) -> io::Result<AnyStream> {
        let shared = self.shared.clone();
        let id = self.next_stream.fetch_add(1, Ordering::Relaxed);
        let (app, relay_read, slot) = shared.add_stream(id);
        let StreamSlot {
            answered,
            done,
            app_dropped,
            ..
        } = slot;
        // Cancellation may leave a partial frame on the wire.
        let opening = shared.closed.clone().drop_guard();

        let mut frames = BytesMut::new();
        if id == 1 {
            // Goes out with the first stream, as one packet.
            let settings = format!(
                "v=2\nclient=clash-rs/{}\npadding-md5={}",
                env!("CARGO_PKG_VERSION"),
                shared.writer.lock().await.padding.md5()
            );
            frames = encode_frame(CMD_SETTINGS, 0, settings.as_bytes())?;
        }
        let mut address = BytesMut::new();
        destination.write_buf(&mut address);
        frames.extend_from_slice(&encode_frame(CMD_SYN, id, &[])?);
        frames.extend_from_slice(&encode_frame(CMD_PSH, id, &address)?);

        // The first stream follows a handshake, so the server is there.
        let expect_ack = id > 1 && self.is_reusable();
        shared.send_within(SYNACK_TIMEOUT, &frames).await?;
        opening.disarm();

        tokio::spawn(async move {
            let ack_timeout = async {
                if expect_ack {
                    tokio::time::sleep(SYNACK_TIMEOUT).await;
                    if !answered.load(Ordering::Relaxed) {
                        return;
                    }
                }
                std::future::pending().await
            };
            tokio::select! {
                result = shared.forward(id, relay_read, done, app_dropped) => {
                    if let Err(err) = result {
                        debug!("anytls {} stream {id}: {err}", shared.name);
                    }
                }
                _ = ack_timeout => {
                    debug!("anytls {} stream {id} got no reply", shared.name);
                    shared.closed.cancel();
                }
            }
            if expect_ack && !answered.load(Ordering::Relaxed) {
                // It may be dead, so do not let the next stream wait for it.
                shared.closed.cancel();
            }
            shared.end_stream(id);
            on_end(self);
        });

        Ok(app)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use tokio::io::{AsyncRead, duplex};

    use super::{super::framing::write_frame, *};

    impl Session {
        pub(in super::super) async fn closed(&self) {
            self.shared.closed.cancelled().await;
        }
    }

    fn destination() -> io::Result<SocksAddr> {
        SocksAddr::try_from(("1.2.3.4".to_owned(), 80))
    }

    async fn connect_with(
        padding: &Arc<CurrentPadding>,
    ) -> io::Result<(Arc<Session>, DuplexStream)> {
        let (client, server) = duplex(1 << 20);
        let session = Session::connect(
            "test",
            Box::new(client),
            "secret",
            padding.clone(),
            NetworkPoolContext::default(),
        )
        .await?;
        Ok((session, server))
    }

    fn no_padding() -> Arc<CurrentPadding> {
        let padding = CurrentPadding::default();
        if let Some(scheme) = PaddingScheme::parse(b"stop=0") {
            padding.set(scheme);
        }
        Arc::new(padding)
    }

    /// A session with a version 2 server, and the server's end after the
    /// authentication.
    pub(in super::super) async fn connected()
    -> io::Result<(Arc<Session>, DuplexStream)> {
        let (session, mut server) = connect_with(&no_padding()).await?;
        server.read_exact(&mut [0; 34]).await?;
        write_frame(&mut server, CMD_SERVER_SETTINGS, 0, b"v=2").await?;
        while !session.is_reusable() {
            tokio::task::yield_now().await;
        }
        Ok((session, server))
    }

    /// The next frame that is not padding.
    async fn next_frame(
        server: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<(u8, u32, Vec<u8>)> {
        loop {
            let frame = read_frame(server).await?;
            if frame.0 != CMD_WASTE {
                return Ok(frame);
            }
        }
    }

    async fn open(
        session: &Arc<Session>,
        server: &mut DuplexStream,
    ) -> io::Result<(AnyStream, u32)> {
        let stream = session.clone().open_stream(&destination()?, drop).await?;
        loop {
            if let (CMD_PSH, id, _) = next_frame(server).await? {
                return Ok((stream, id));
            }
        }
    }

    #[tokio::test]
    async fn first_stream_sends_the_handshake() -> anyhow::Result<()> {
        let padding = Arc::new(CurrentPadding::default());
        let (session, mut server) = connect_with(&padding).await?;
        let _stream = session.open_stream(&destination()?, drop).await?;

        let mut hash = [0; 32];
        server.read_exact(&mut hash).await?;
        assert_eq!(&hash, Sha256::digest(b"secret").as_slice());
        assert_eq!(server.read_u16().await?, 30);
        server.read_exact(&mut [0; 30]).await?;

        let (cmd, id, data) = next_frame(&mut server).await?;
        assert_eq!((cmd, id), (CMD_SETTINGS, 0));
        let settings = String::from_utf8(data)?;
        assert!(settings.starts_with("v=2\nclient=clash-rs/"));
        assert!(settings.ends_with(padding.get().md5()));

        assert_eq!(next_frame(&mut server).await?, (CMD_SYN, 1, vec![]));
        let mut address = BytesMut::new();
        destination()?.write_buf(&mut address);
        assert_eq!(
            next_frame(&mut server).await?,
            (CMD_PSH, 1, address.to_vec())
        );
        Ok(())
    }

    #[tokio::test]
    async fn packets_are_split_and_padded() -> anyhow::Result<()> {
        async fn sent(scheme: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
            let padding = PaddingScheme::parse(scheme.as_bytes())
                .ok_or_else(|| anyhow::anyhow!("invalid scheme"))?;
            let (client, mut server) = duplex(4096);
            let (_read, io) = tokio::io::split(Box::new(client) as AnyStream);
            let mut writer = Writer {
                io,
                padding: Arc::new(padding),
                packets: 1,
            };
            writer.send(payload).await?;
            writer.io.shutdown().await?;
            let mut wire = Vec::new();
            server.read_to_end(&mut wire).await?;
            Ok(wire)
        }
        let waste = |len: usize| -> io::Result<Vec<u8>> {
            Ok(encode_frame(CMD_WASTE, 0, &vec![0; len])?.to_vec())
        };

        // Padded to the size, header included.
        assert_eq!(
            sent("stop=2\n1=20-20", b"abc").await?,
            [b"abc".to_vec(), waste(10)?].concat()
        );
        // No room for a header.
        assert_eq!(sent("stop=2\n1=9-9", b"abc").await?, b"abc");
        // `c` stops once the payload is sent.
        assert_eq!(sent("stop=2\n1=3-3,c,20-20", b"abc").await?, b"abc");
        assert_eq!(
            sent("stop=2\n1=3-3,20-20", b"abc").await?,
            [b"abc".to_vec(), waste(20)?].concat()
        );
        // The rest goes out as it is.
        assert_eq!(sent("stop=2\n1=2-2,c,2-2", b"abcdef").await?, b"abcdef");
        assert_eq!(sent("stop=1\n1=20-20", b"abc").await?, b"abc");
        Ok(())
    }

    #[tokio::test]
    async fn new_sessions_use_the_scheme_from_the_server() -> anyhow::Result<()> {
        let padding = no_padding();
        let (session, mut server) = connect_with(&padding).await?;
        write_frame(&mut server, CMD_UPDATE_PADDING_SCHEME, 0, b"stop=1\n0=5-5")
            .await?;
        write_frame(&mut server, CMD_UPDATE_PADDING_SCHEME, 0, b"bad").await?;
        write_frame(&mut server, CMD_ALERT, 0, b"bye").await?;
        session.closed().await;

        let (_session, mut server) = connect_with(&padding).await?;
        server.read_exact(&mut [0; 32]).await?;
        assert_eq!(server.read_u16().await?, 5);
        Ok(())
    }

    #[tokio::test]
    async fn relays_until_the_server_ends_the_stream() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (mut stream, id) = open(&session, &mut server).await?;
        stream.write_all(b"request").await?;
        assert_eq!(
            next_frame(&mut server).await?,
            (CMD_PSH, id, b"request".to_vec())
        );
        write_frame(&mut server, CMD_PSH, id, b"response").await?;
        write_frame(&mut server, CMD_FIN, id, &[]).await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        assert_eq!(response, b"response");
        drop(stream);

        // It is not answered with a FIN, and the session goes on.
        write_frame(&mut server, CMD_HEART_REQUEST, 0, &[]).await?;
        assert_eq!(
            next_frame(&mut server).await?,
            (CMD_HEART_RESPONSE, 0, vec![])
        );
        assert!(!session.is_closed());
        Ok(())
    }

    #[tokio::test]
    async fn unread_data_of_an_ended_stream_does_not_block() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (mut first, id) = open(&session, &mut server).await?;
        let chunk = vec![0; u16::MAX as usize];
        for _ in 0..=super::super::Handler::DUPLEX_BUFFER_SIZE / chunk.len() {
            write_frame(&mut server, CMD_PSH, id, &chunk).await?;
        }
        first.shutdown().await?;
        assert_eq!(next_frame(&mut server).await?, (CMD_FIN, id, vec![]));

        let (mut second, id) = open(&session, &mut server).await?;
        write_frame(&mut server, CMD_PSH, id, b"ok").await?;
        let mut response = [0; 2];
        second.read_exact(&mut response).await?;
        assert_eq!(&response, b"ok");
        Ok(())
    }

    #[tokio::test]
    async fn refused_stream_ends_but_not_the_session() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (mut stream, id) = open(&session, &mut server).await?;
        write_frame(&mut server, CMD_SYNACK, id, b"refused").await?;
        assert_eq!(stream.read(&mut [0; 1]).await?, 0);
        assert!(!session.is_closed());
        Ok(())
    }

    #[tokio::test]
    async fn session_that_never_answered_is_closed() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        drop(open(&session, &mut server).await?);
        assert_eq!(next_frame(&mut server).await?, (CMD_FIN, 1, vec![]));
        assert!(!session.is_closed(), "the first stream needs no reply");

        drop(open(&session, &mut server).await?);
        session.closed().await;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn opening_a_stream_does_not_wait_forever() -> anyhow::Result<()> {
        let (client, _server) = duplex(40);
        let session = Session::connect(
            "test",
            Box::new(client),
            "secret",
            no_padding(),
            NetworkPoolContext::default(),
        )
        .await?;
        // The buffer has no room for the frames, and nobody reads it.
        let opened = session.clone().open_stream(&destination()?, drop).await;
        assert!(opened.is_err());
        assert!(session.is_closed());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_send_of_an_ended_stream_closes_the_session() -> anyhow::Result<()>
    {
        let (client, mut server) = duplex(256);
        let session = Session::connect(
            "test",
            Box::new(client),
            "secret",
            no_padding(),
            NetworkPoolContext::default(),
        )
        .await?;
        let mut stream = session.clone().open_stream(&destination()?, drop).await?;
        // More than the connection holds, and nobody reads it.
        stream.write_all(&[0; 1024]).await?;
        tokio::time::sleep(STALL_TIMEOUT * 2).await;
        assert!(!session.is_closed(), "the stream has not ended");
        write_frame(&mut server, CMD_FIN, 1, &[]).await?;
        tokio::time::timeout(STALL_TIMEOUT * 2, session.closed()).await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_local_stream_bounds_stalled_writes() -> anyhow::Result<()>
    {
        let (client, _server) = duplex(256);
        let session = Session::connect(
            "test",
            Box::new(client),
            "secret",
            no_padding(),
            NetworkPoolContext::default(),
        )
        .await?;
        let mut stream = session.clone().open_stream(&destination()?, drop).await?;
        stream.write_all(&[0; 1024]).await?;
        tokio::task::yield_now().await;
        drop(stream);
        tokio::time::timeout(STALL_TIMEOUT * 2, session.closed()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn dropping_stream_flushes_buffered_payload_before_fin()
    -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (mut stream, id) = open(&session, &mut server).await?;
        stream.write_all(b"last").await?;
        drop(stream);
        assert_eq!(
            next_frame(&mut server).await?,
            (CMD_PSH, id, b"last".to_vec())
        );
        assert_eq!(next_frame(&mut server).await?, (CMD_FIN, id, vec![]));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_replies_do_not_pile_up() -> anyhow::Result<()> {
        let (client, mut server) = duplex(64);
        let _session = Session::connect(
            "test",
            Box::new(client),
            "secret",
            no_padding(),
            NetworkPoolContext::default(),
        )
        .await?;
        for _ in 0..100 {
            write_frame(&mut server, CMD_HEART_REQUEST, 0, &[]).await?;
        }
        server.read_exact(&mut [0; 34]).await?;
        let mut replies = 0;
        while let Ok(frame) =
            tokio::time::timeout(SYNACK_TIMEOUT, read_frame(&mut server)).await
        {
            assert_eq!(frame?, (CMD_HEART_RESPONSE, 0, vec![]));
            replies += 1;
        }
        assert!((1..20).contains(&replies), "{replies} replies");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn reused_session_without_a_reply_is_closed() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (first, _) = open(&session, &mut server).await?;
        tokio::time::sleep(SYNACK_TIMEOUT * 2).await;
        assert!(!session.is_closed(), "the first stream needs no reply");
        drop(first);

        let (_acked, id) = open(&session, &mut server).await?;
        write_frame(&mut server, CMD_SYNACK, id, &[]).await?;
        tokio::time::sleep(SYNACK_TIMEOUT * 2).await;
        assert!(!session.is_closed());

        let (mut stuck, _) = open(&session, &mut server).await?;
        assert_eq!(stuck.read(&mut [0; 1]).await?, 0);
        assert!(session.is_closed());
        Ok(())
    }

    /// Serves one end of a connection. Streams echo what follows the
    /// destination.
    pub(in super::super) async fn serve_echo(server: AnyStream) {
        serve("test", server, |mut stream| {
            tokio::spawn(async move {
                SocksAddr::read_from(&mut stream).await?;
                let (mut read, mut write) = tokio::io::split(stream);
                tokio::io::copy(&mut read, &mut write).await
            });
            true
        })
        .await;
    }

    fn echo_server() -> DuplexStream {
        let (client, server) = duplex(1 << 20);
        tokio::spawn(serve_echo(Box::new(server)));
        client
    }

    #[tokio::test]
    async fn serves_several_streams_at_once() -> anyhow::Result<()> {
        let mut client = echo_server();
        write_frame(&mut client, CMD_SETTINGS, 0, b"v=2").await?;
        assert_eq!(
            read_frame(&mut client).await?,
            (CMD_SERVER_SETTINGS, 0, b"v=2".to_vec())
        );

        let mut address = BytesMut::new();
        destination()?.write_buf(&mut address);
        for id in [1, 2] {
            write_frame(&mut client, CMD_SYN, id, &[]).await?;
            write_frame(&mut client, CMD_PSH, id, &address).await?;
            assert_eq!(read_frame(&mut client).await?, (CMD_SYNACK, id, vec![]));
        }
        for (id, data) in [(2, b"two"), (1, b"one"), (2, b"2nd")] {
            write_frame(&mut client, CMD_PSH, id, data).await?;
            assert_eq!(read_frame(&mut client).await?, (CMD_PSH, id, data.to_vec()));
        }

        // The end of one stream leaves the other alone.
        write_frame(&mut client, CMD_FIN, 1, &[]).await?;
        write_frame(&mut client, CMD_PSH, 1, b"late").await?;
        write_frame(&mut client, CMD_PSH, 2, b"still here").await?;
        assert_eq!(
            read_frame(&mut client).await?,
            (CMD_PSH, 2, b"still here".to_vec())
        );
        Ok(())
    }

    #[tokio::test]
    async fn our_client_reuses_a_session_with_our_server() -> anyhow::Result<()> {
        let (client, mut server) = duplex(1 << 20);
        let session = Session::connect(
            "test",
            Box::new(client),
            "secret",
            no_padding(),
            NetworkPoolContext::default(),
        )
        .await?;
        server.read_exact(&mut [0; 34]).await?;
        let mut wire = echo_server();
        tokio::spawn(async move {
            tokio::io::copy_bidirectional(&mut server, &mut wire).await
        });

        for _ in 0..3 {
            let (ended, end) = tokio::sync::oneshot::channel();
            let mut stream = session
                .clone()
                .open_stream(&destination()?, |session| {
                    let _ = ended.send(session.is_reusable());
                })
                .await?;
            stream.write_all(b"ping").await?;
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"ping");
            drop(stream);
            assert!(end.await?);
        }
        Ok(())
    }

    /// Serves one end of a connection. Keeps the streams without reading them.
    fn stalled_server(buffer: usize) -> DuplexStream {
        let (client, server) = duplex(buffer);
        tokio::spawn(async move {
            let streams = Mutex::new(Vec::new());
            serve("test", Box::new(server), move |stream| {
                streams
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(stream);
                true
            })
            .await;
        });
        client
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_stream_ends_only_if_it_holds_up_others() -> anyhow::Result<()> {
        let mut client = stalled_server(1 << 20);
        write_frame(&mut client, CMD_SETTINGS, 0, b"v=1").await?;
        write_frame(&mut client, CMD_SYN, 1, &[]).await?;
        let chunk = vec![0; u16::MAX as usize];
        for _ in 0..=super::super::Handler::DUPLEX_BUFFER_SIZE / chunk.len() {
            write_frame(&mut client, CMD_PSH, 1, &chunk).await?;
        }
        let wait = STALL_TIMEOUT * 3;
        let frame = tokio::time::timeout(wait, read_frame(&mut client)).await;
        assert!(frame.is_err(), "a stream on its own may stall");

        let mut client = stalled_server(1 << 20);
        write_frame(&mut client, CMD_SETTINGS, 0, b"v=1").await?;
        for id in [1, 2] {
            write_frame(&mut client, CMD_SYN, id, &[]).await?;
        }
        for _ in 0..=super::super::Handler::DUPLEX_BUFFER_SIZE / chunk.len() {
            write_frame(&mut client, CMD_PSH, 1, &chunk).await?;
        }
        write_frame(&mut client, CMD_HEART_REQUEST, 0, &[]).await?;
        let mut frames = vec![
            tokio::time::timeout(wait, read_frame(&mut client)).await??,
            tokio::time::timeout(wait, read_frame(&mut client)).await??,
        ];
        frames.sort();
        assert_eq!(
            frames,
            [(CMD_FIN, 1, vec![]), (CMD_HEART_RESPONSE, 0, vec![])]
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_synack_closes_the_session() -> anyhow::Result<()> {
        // Room for the server settings, but not for the SYNACK.
        let mut client = stalled_server(FRAME_HEADER_LEN + 5);
        write_frame(&mut client, CMD_SETTINGS, 0, b"v=2").await?;
        write_frame(&mut client, CMD_SYN, 1, &[]).await?;
        tokio::time::sleep(STALL_TIMEOUT * 2).await;
        assert!(write_frame(&mut client, CMD_SYN, 2, &[]).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn refuses_streams_before_the_settings() -> anyhow::Result<()> {
        let mut client = echo_server();
        write_frame(&mut client, CMD_SYN, 1, &[]).await?;
        assert_eq!(read_frame(&mut client).await?.0, CMD_ALERT);
        assert!(read_frame(&mut client).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn settings_decide_what_the_server_sends() -> anyhow::Result<()> {
        // A version 1 client with another scheme gets ours, and no SYNACK.
        let mut client = echo_server();
        write_frame(&mut client, CMD_SETTINGS, 0, b"v=1\npadding-md5=x").await?;
        assert_eq!(
            read_frame(&mut client).await?,
            (
                CMD_UPDATE_PADDING_SCHEME,
                0,
                DEFAULT_SCHEME.as_bytes().to_vec()
            )
        );
        let mut data = BytesMut::new();
        destination()?.write_buf(&mut data);
        data.extend_from_slice(b"hi");
        write_frame(&mut client, CMD_SYN, 1, &[]).await?;
        write_frame(&mut client, CMD_PSH, 1, &data).await?;
        assert_eq!(read_frame(&mut client).await?, (CMD_PSH, 1, b"hi".to_vec()));
        Ok(())
    }
}
