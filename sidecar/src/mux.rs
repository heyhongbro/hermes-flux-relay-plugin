use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{
    atomic::{AtomicU32, AtomicUsize, Ordering},
    Arc, Mutex,
};

use bytes::{BufMut, Bytes, BytesMut};
use hermes_relay_protocol::wire::{substream_frame::Payload, SubstreamFrame};
use hermes_relay_protocol::{DEFAULT_CHUNK_LEN, THROTTLED_CHUNK_LEN};
use prost::Message;
use tokio::sync::{mpsc, watch, Notify, OwnedSemaphorePermit, Semaphore};

pub const YAMUX_VERSION: u8 = 0;
pub const YAMUX_TYPE_DATA: u8 = 0;
pub const YAMUX_TYPE_WINDOW_UPDATE: u8 = 1;
pub const YAMUX_TYPE_PING: u8 = 2;
pub const YAMUX_TYPE_GOAWAY: u8 = 3;

pub const YAMUX_FLAG_SYN: u16 = 0x0001;
pub const YAMUX_FLAG_ACK: u16 = 0x0002;
pub const YAMUX_FLAG_FIN: u16 = 0x0004;
pub const YAMUX_FLAG_RST: u16 = 0x0008;

pub const DEFAULT_INITIAL_WINDOW: u32 = 262_144;
pub const THROTTLED_BULK_WINDOW: u32 = 16_384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamuxFrame {
    pub frame_type: u8,
    pub flags: u16,
    pub stream_id: u32,
    pub length: u32,
    pub data: Bytes,
}

impl YamuxFrame {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(12 + self.data.len());
        buf.put_u8(YAMUX_VERSION);
        buf.put_u8(self.frame_type);
        buf.put_u16(self.flags);
        buf.put_u32(self.stream_id);
        let len_field = if self.frame_type == YAMUX_TYPE_DATA {
            self.data.len() as u32
        } else {
            self.length
        };
        buf.put_u32(len_field);
        if self.frame_type == YAMUX_TYPE_DATA && !self.data.is_empty() {
            buf.extend_from_slice(&self.data);
        }
        buf.freeze()
    }
}

pub struct YamuxParser {
    buf: BytesMut,
}

impl Default for YamuxParser {
    fn default() -> Self {
        Self::new()
    }
}

impl YamuxParser {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(32 * 1024),
        }
    }

    pub fn push_and_parse(&mut self, chunk: &[u8]) -> Result<Vec<YamuxFrame>, &'static str> {
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();
        loop {
            if self.buf.len() < 12 {
                break;
            }
            if self.buf[0] != YAMUX_VERSION {
                return Err("unsupported yamux version");
            }
            let frame_type = self.buf[1];
            let flags = u16::from_be_bytes([self.buf[2], self.buf[3]]);
            let stream_id = u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]);
            let length = u32::from_be_bytes([self.buf[8], self.buf[9], self.buf[10], self.buf[11]]);

            if frame_type == YAMUX_TYPE_DATA {
                let total = 12usize
                    .checked_add(length as usize)
                    .ok_or("yamux length overflow")?;
                if length > 1024 * 1024 {
                    return Err("yamux data frame too large");
                }
                if self.buf.len() < total {
                    break;
                }
                let _ = self.buf.split_to(12);
                let data = self.buf.split_to(length as usize).freeze();
                frames.push(YamuxFrame {
                    frame_type,
                    flags,
                    stream_id,
                    length,
                    data,
                });
            } else {
                let _ = self.buf.split_to(12);
                frames.push(YamuxFrame {
                    frame_type,
                    flags,
                    stream_id,
                    length,
                    data: Bytes::new(),
                });
            }
        }
        Ok(frames)
    }
}

/// Decodes length-prefixed `SubstreamFrame`s (`u32_be(len) || proto`) from a Yamux stream's data chunks.
#[derive(Default)]
pub struct SubstreamFrameReader {
    buf: BytesMut,
}

impl SubstreamFrameReader {
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<SubstreamFrame>, &'static str> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            if len > hermes_relay_protocol::wire::MAX_SUBSTREAM_FRAME_LEN {
                return Err("substream frame exceeds max len");
            }
            if self.buf.len() < 4 + len {
                break;
            }
            let _ = self.buf.split_to(4);
            let payload = self.buf.split_to(len).freeze();
            let frame = SubstreamFrame::decode(payload.as_ref()).map_err(|_| "invalid proto")?;
            out.push(frame);
        }
        Ok(out)
    }
}

pub const FAIR_LOW_PER_STREAM_CAP: usize = 8;
pub const FAIR_LOW_QUANTUM_BYTES: usize = 16 * 1024;
const MAX_DROPPED_STREAM_TOMBSTONES: usize = 4096;

struct PerStreamQueue {
    frames: VecDeque<(YamuxFrame, OwnedSemaphorePermit)>,
    sem: Arc<Semaphore>,
}

struct FairLowInner {
    queues: HashMap<u32, PerStreamQueue>,
    rr_order: VecDeque<u32>,
    in_rr: HashSet<u32>,
    dropped_streams: HashSet<u32>,
    dropped_order: VecDeque<u32>,
    sender_count: usize,
    closed: bool,
}

pub struct FairLowSender {
    inner: Arc<Mutex<FairLowInner>>,
    item_notify: Arc<Notify>,
    per_stream_cap: usize,
}

impl Clone for FairLowSender {
    fn clone(&self) -> Self {
        {
            let mut guard = self.inner.lock().expect("fair_low");
            guard.sender_count = guard.sender_count.saturating_add(1);
        }
        Self {
            inner: Arc::clone(&self.inner),
            item_notify: Arc::clone(&self.item_notify),
            per_stream_cap: self.per_stream_cap,
        }
    }
}

impl Drop for FairLowSender {
    fn drop(&mut self) {
        let should_notify = {
            let mut guard = self.inner.lock().expect("fair_low");
            guard.sender_count = guard.sender_count.saturating_sub(1);
            guard.sender_count == 0
        };
        if should_notify {
            self.item_notify.notify_waiters();
        }
    }
}

impl FairLowSender {
    #[allow(clippy::result_unit_err)]
    pub async fn send(&self, yf: YamuxFrame) -> Result<(), ()> {
        let stream_id = yf.stream_id;
        let sem = {
            let mut guard = self.inner.lock().expect("fair_low");
            if guard.closed || guard.dropped_streams.contains(&stream_id) {
                return Err(());
            }
            let cap = self.per_stream_cap;
            let entry = guard
                .queues
                .entry(stream_id)
                .or_insert_with(|| PerStreamQueue {
                    frames: VecDeque::new(),
                    sem: Arc::new(Semaphore::new(cap)),
                });
            Arc::clone(&entry.sem)
        };
        let permit = sem.acquire_owned().await.map_err(|_| ())?;
        {
            let mut guard = self.inner.lock().expect("fair_low");
            if guard.closed || guard.dropped_streams.contains(&stream_id) {
                return Err(());
            }
            let cap = self.per_stream_cap;
            let entry = guard
                .queues
                .entry(stream_id)
                .or_insert_with(|| PerStreamQueue {
                    frames: VecDeque::new(),
                    sem: Arc::new(Semaphore::new(cap)),
                });
            entry.frames.push_back((yf, permit));
            if guard.in_rr.insert(stream_id) {
                guard.rr_order.push_back(stream_id);
            }
        }
        self.item_notify.notify_one();
        Ok(())
    }

    pub fn drop_stream(&self, stream_id: u32) {
        let mut guard = self.inner.lock().expect("fair_low");
        if guard.dropped_streams.insert(stream_id) {
            guard.dropped_order.push_back(stream_id);
            while guard.dropped_order.len() > MAX_DROPPED_STREAM_TOMBSTONES {
                if let Some(evicted) = guard.dropped_order.pop_front() {
                    guard.dropped_streams.remove(&evicted);
                }
            }
        }
        guard.in_rr.remove(&stream_id);
        guard.rr_order.retain(|&id| id != stream_id);
        if let Some(q) = guard.queues.remove(&stream_id) {
            q.sem.close();
            drop(q.frames);
        }
    }
}

pub struct FairLowReceiver {
    inner: Arc<Mutex<FairLowInner>>,
    item_notify: Arc<Notify>,
    current_stream: Option<u32>,
    current_turn_bytes: usize,
}

impl Drop for FairLowReceiver {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().expect("fair_low");
        guard.closed = true;
        for (_, q) in guard.queues.drain() {
            q.sem.close();
        }
        guard.rr_order.clear();
        guard.in_rr.clear();
    }
}

impl FairLowReceiver {
    pub fn has_queued(&self) -> bool {
        let guard = self.inner.lock().expect("fair_low");
        if let Some(sid) = self.current_stream {
            if guard.queues.get(&sid).is_some_and(|q| !q.frames.is_empty()) {
                return true;
            }
        }
        !guard.rr_order.is_empty()
    }

    fn pop_stream_frame(
        guard: &mut FairLowInner,
        sid: u32,
    ) -> Option<(YamuxFrame, OwnedSemaphorePermit, bool)> {
        let popped = {
            let q = guard.queues.get_mut(&sid)?;
            let item = q.frames.pop_front()?;
            let still_has_more = !q.frames.is_empty();
            let can_prune = !still_has_more && Arc::strong_count(&q.sem) == 1;
            (item.0, item.1, still_has_more, can_prune)
        };
        if popped.3 {
            guard.queues.remove(&sid);
        }
        Some((popped.0, popped.1, popped.2))
    }

    fn pop_next_locked(
        current_stream: &mut Option<u32>,
        current_turn_bytes: &mut usize,
        guard: &mut FairLowInner,
    ) -> Option<YamuxFrame> {
        if let Some(sid) = *current_stream {
            if *current_turn_bytes < FAIR_LOW_QUANTUM_BYTES {
                if let Some((yf, permit, still_has_more)) = Self::pop_stream_frame(guard, sid) {
                    drop(permit);
                    *current_turn_bytes =
                        current_turn_bytes.saturating_add(yf.data.len().max(1));
                    if !still_has_more {
                        *current_stream = None;
                        *current_turn_bytes = 0;
                    } else if *current_turn_bytes >= FAIR_LOW_QUANTUM_BYTES {
                        if guard.in_rr.insert(sid) {
                            guard.rr_order.push_back(sid);
                        }
                        *current_stream = None;
                        *current_turn_bytes = 0;
                    }
                    return Some(yf);
                }
            } else if guard
                .queues
                .get(&sid)
                .is_some_and(|q| !q.frames.is_empty())
                && guard.in_rr.insert(sid)
            {
                guard.rr_order.push_back(sid);
            }
            *current_stream = None;
            *current_turn_bytes = 0;
        }

        while let Some(sid) = guard.rr_order.pop_front() {
            guard.in_rr.remove(&sid);
            if let Some((yf, permit, still_has_more)) = Self::pop_stream_frame(guard, sid) {
                drop(permit);
                let bytes = yf.data.len().max(1);
                if still_has_more {
                    if bytes < FAIR_LOW_QUANTUM_BYTES {
                        *current_stream = Some(sid);
                        *current_turn_bytes = bytes;
                    } else if guard.in_rr.insert(sid) {
                        guard.rr_order.push_back(sid);
                    }
                }
                return Some(yf);
            }
        }
        None
    }

    /// 100% cancel-safe for `tokio::select!`.
    pub async fn recv(&mut self) -> Option<YamuxFrame> {
        loop {
            let notified = self.item_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut guard = self.inner.lock().expect("fair_low");
                if let Some(frame) = Self::pop_next_locked(
                    &mut self.current_stream,
                    &mut self.current_turn_bytes,
                    &mut guard,
                ) {
                    return Some(frame);
                }
                if guard.sender_count == 0 {
                    return None;
                }
            }
            notified.await;
        }
    }
}

pub fn fair_low_channel(per_stream_cap: usize) -> (FairLowSender, FairLowReceiver) {
    let inner = Arc::new(Mutex::new(FairLowInner {
        queues: HashMap::new(),
        rr_order: VecDeque::new(),
        in_rr: HashSet::new(),
        dropped_streams: HashSet::new(),
        dropped_order: VecDeque::new(),
        sender_count: 1,
        closed: false,
    }));
    let item_notify = Arc::new(Notify::new());
    (
        FairLowSender {
            inner: Arc::clone(&inner),
            item_notify: Arc::clone(&item_notify),
            per_stream_cap: per_stream_cap.max(1),
        },
        FairLowReceiver {
            inner,
            item_notify,
            current_stream: None,
            current_turn_bytes: 0,
        },
    )
}

#[derive(Clone)]
enum LowSender {
    Mpsc(mpsc::Sender<YamuxFrame>),
    Fair(FairLowSender),
}

impl LowSender {
    async fn send(&self, yf: YamuxFrame) -> Result<(), ()> {
        match self {
            LowSender::Mpsc(tx) => tx.send(yf).await.map_err(|_| ()),
            LowSender::Fair(tx) => tx.send(yf).await,
        }
    }

    fn drop_stream(&self, stream_id: u32) {
        if let LowSender::Fair(tx) = self {
            tx.drop_stream(stream_id);
        }
    }
}

#[derive(Clone)]
pub struct PrioritizedMuxSender {
    ctrl_tx: mpsc::Sender<YamuxFrame>,
    high_tx: mpsc::Sender<YamuxFrame>,
    low_tx: LowSender,
    max_chunk_bytes: Arc<AtomicUsize>,
    bulk_window_bytes: Arc<AtomicU32>,
}

impl PrioritizedMuxSender {
    pub fn new(
        ctrl_tx: mpsc::Sender<YamuxFrame>,
        high_tx: mpsc::Sender<YamuxFrame>,
        low_tx: mpsc::Sender<YamuxFrame>,
    ) -> Self {
        Self {
            ctrl_tx,
            high_tx,
            low_tx: LowSender::Mpsc(low_tx),
            max_chunk_bytes: Arc::new(AtomicUsize::new(DEFAULT_CHUNK_LEN)),
            bulk_window_bytes: Arc::new(AtomicU32::new(DEFAULT_INITIAL_WINDOW)),
        }
    }

    pub fn new_fair(
        ctrl_tx: mpsc::Sender<YamuxFrame>,
        high_tx: mpsc::Sender<YamuxFrame>,
        low_tx: FairLowSender,
    ) -> Self {
        Self {
            ctrl_tx,
            high_tx,
            low_tx: LowSender::Fair(low_tx),
            max_chunk_bytes: Arc::new(AtomicUsize::new(DEFAULT_CHUNK_LEN)),
            bulk_window_bytes: Arc::new(AtomicU32::new(DEFAULT_INITIAL_WINDOW)),
        }
    }

    pub fn drop_low_stream(&self, stream_id: u32) {
        self.low_tx.drop_stream(stream_id);
    }

    pub fn set_throttled(&self, throttled: bool, rec_chunk: Option<u32>, rec_window: Option<u32>) {
        if throttled {
            let chunk = rec_chunk
                .map(|v| (v as usize).clamp(1024, THROTTLED_CHUNK_LEN))
                .unwrap_or(THROTTLED_CHUNK_LEN);
            let win = rec_window
                .map(|v| v.clamp(8_192, THROTTLED_BULK_WINDOW))
                .unwrap_or(THROTTLED_BULK_WINDOW);
            self.max_chunk_bytes.store(chunk, Ordering::Relaxed);
            self.bulk_window_bytes.store(win, Ordering::Relaxed);
        } else {
            let chunk = rec_chunk
                .map(|v| (v as usize).clamp(4096, DEFAULT_CHUNK_LEN))
                .unwrap_or(DEFAULT_CHUNK_LEN);
            let win = rec_window
                .map(|v| v.clamp(16_384, DEFAULT_INITIAL_WINDOW))
                .unwrap_or(DEFAULT_INITIAL_WINDOW);
            self.max_chunk_bytes.store(chunk, Ordering::Relaxed);
            self.bulk_window_bytes.store(win, Ordering::Relaxed);
        }
    }

    pub fn max_chunk_bytes(&self) -> usize {
        self.max_chunk_bytes.load(Ordering::Relaxed)
    }

    pub async fn send_substream_frame(
        &self,
        stream_id: u32,
        high_priority: bool,
        frame: &SubstreamFrame,
        fin: bool,
    ) -> Result<(), ()> {
        let encoded = hermes_relay_protocol::wire::encode_length_prefixed(frame).map_err(|_| ())?;
        // Reserve 12 bytes for Yamux header so serialized Yamux frame fits inside one Noise chunk!
        let max_data = self.max_chunk_bytes().saturating_sub(12).max(512);

        let mut offset = 0usize;
        while offset < encoded.len() {
            let end = (offset + max_data).min(encoded.len());
            let is_last = end == encoded.len();
            let flags = if fin && is_last { YAMUX_FLAG_FIN } else { 0 };
            let yf = YamuxFrame {
                frame_type: YAMUX_TYPE_DATA,
                flags,
                stream_id,
                length: (end - offset) as u32,
                data: Bytes::copy_from_slice(&encoded[offset..end]),
            };
            if high_priority {
                self.high_tx.send(yf).await.map_err(|_| ())?;
            } else {
                self.low_tx.send(yf).await?;
            }
            offset = end;
        }
        Ok(())
    }

    pub fn try_send_ctrl_frame(
        &self,
        yf: YamuxFrame,
    ) -> Result<(), mpsc::error::TrySendError<YamuxFrame>> {
        self.ctrl_tx.try_send(yf)
    }

    #[allow(clippy::result_unit_err)]
    pub async fn send_ctrl_frame(&self, yf: YamuxFrame) -> Result<(), ()> {
        self.ctrl_tx.send(yf).await.map_err(|_| ())
    }

    pub fn make_ack_frame(stream_id: u32) -> YamuxFrame {
        YamuxFrame {
            frame_type: YAMUX_TYPE_WINDOW_UPDATE,
            flags: YAMUX_FLAG_ACK,
            stream_id,
            length: 0,
            data: Bytes::new(),
        }
    }

    pub fn make_ping_ack_frame(length: u32) -> YamuxFrame {
        YamuxFrame {
            frame_type: YAMUX_TYPE_PING,
            flags: YAMUX_FLAG_ACK,
            stream_id: 0,
            length,
            data: Bytes::new(),
        }
    }

    pub async fn send_ack(&self, stream_id: u32) -> Result<(), ()> {
        self.ctrl_tx
            .send(Self::make_ack_frame(stream_id))
            .await
            .map_err(|_| ())
    }

    pub async fn send_rst(&self, stream_id: u32) -> Result<(), ()> {
        let yf = YamuxFrame {
            frame_type: YAMUX_TYPE_DATA,
            flags: YAMUX_FLAG_RST,
            stream_id,
            length: 0,
            data: Bytes::new(),
        };
        self.ctrl_tx.send(yf).await.map_err(|_| ())
    }

    pub async fn send_ping_ack(&self, length: u32) -> Result<(), ()> {
        self.ctrl_tx
            .send(Self::make_ping_ack_frame(length))
            .await
            .map_err(|_| ())
    }

    pub async fn send_fin(&self, stream_id: u32, high_priority: bool) -> Result<(), ()> {
        let yf = YamuxFrame {
            frame_type: YAMUX_TYPE_DATA,
            flags: YAMUX_FLAG_FIN,
            stream_id,
            length: 0,
            data: Bytes::new(),
        };
        if high_priority {
            self.high_tx.send(yf).await.map_err(|_| ())
        } else {
            self.low_tx.send(yf).await
        }
    }
}

pub enum StreamKind {
    Unknown,
    HttpReq,
    WsTunnel,
}

pub struct StreamDispatchTable {
    streams: Mutex<HashMap<u32, mpsc::Sender<(Bytes, bool)>>>,
    cancels: Mutex<HashMap<u32, watch::Sender<bool>>>,
    kinds: Mutex<HashMap<u32, bool>>, // true = high_priority
}

impl Default for StreamDispatchTable {
    fn default() -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            cancels: Mutex::new(HashMap::new()),
            kinds: Mutex::new(HashMap::new()),
        }
    }
}

impl StreamDispatchTable {
    pub fn insert(&self, stream_id: u32, tx: mpsc::Sender<(Bytes, bool)>) {
        let _ = self.insert_with_cancel(stream_id, tx);
    }

    pub fn insert_with_cancel(
        &self,
        stream_id: u32,
        tx: mpsc::Sender<(Bytes, bool)>,
    ) -> watch::Receiver<bool> {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.streams.lock().expect("streams").insert(stream_id, tx);
        self.cancels
            .lock()
            .expect("cancels")
            .insert(stream_id, cancel_tx);
        cancel_rx
    }

    pub fn get(&self, stream_id: u32) -> Option<mpsc::Sender<(Bytes, bool)>> {
        self.streams.lock().expect("streams").get(&stream_id).cloned()
    }

    /// Closes inbound request-body channel on client FIN while keeping stream cancellation active
    /// until the response completes or YAMUX_FLAG_RST arrives.
    pub fn close_inbound(&self, stream_id: u32) {
        self.streams.lock().expect("streams").remove(&stream_id);
    }

    /// Triggers cancellation on YAMUX_FLAG_RST even if client already sent FIN on HttpReqHead.
    pub fn cancel(&self, stream_id: u32) {
        self.streams.lock().expect("streams").remove(&stream_id);
        if let Some(cancel_tx) = self.cancels.lock().expect("cancels").remove(&stream_id) {
            let _ = cancel_tx.send(true);
        }
        self.kinds.lock().expect("kinds").remove(&stream_id);
    }

    pub fn remove(&self, stream_id: u32) {
        self.streams.lock().expect("streams").remove(&stream_id);
        self.cancels.lock().expect("cancels").remove(&stream_id);
        self.kinds.lock().expect("kinds").remove(&stream_id);
    }

    /// Drains all active substream entries and signals cancellation after releasing all locks.
    pub fn clear(&self) {
        let drained_streams = std::mem::take(&mut *self.streams.lock().expect("streams"));
        let drained_cancels = std::mem::take(&mut *self.cancels.lock().expect("cancels"));
        let drained_kinds = std::mem::take(&mut *self.kinds.lock().expect("kinds"));
        for (_, cancel_tx) in drained_cancels {
            let _ = cancel_tx.send(true);
        }
        drop(drained_streams);
        drop(drained_kinds);
    }

    pub fn active_count(&self) -> usize {
        let s = self.streams.lock().expect("streams").len();
        let c = self.cancels.lock().expect("cancels").len();
        s.max(c)
    }

    pub fn set_high_priority(&self, stream_id: u32, high: bool) {
        self.kinds.lock().expect("kinds").insert(stream_id, high);
    }

    pub fn is_high_priority(frame: &SubstreamFrame) -> bool {
        matches!(
            frame.payload,
            Some(Payload::WsOpen(_))
                | Some(Payload::WsOpenAck(_))
                | Some(Payload::WsFrame(_))
                | Some(Payload::WsClose(_))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_dispatch_table_clear_cancels_and_resets_count() {
        let table = StreamDispatchTable::default();
        let (tx1, _rx1) = mpsc::channel(1);
        let (tx2, _rx2) = mpsc::channel(1);
        let cancel1 = table.insert_with_cancel(1, tx1);
        let cancel2 = table.insert_with_cancel(2, tx2);
        table.set_high_priority(1, true);
        table.close_inbound(2); // keep stream 2 cancel-only (post-FIN HTTP req)
        assert_eq!(table.active_count(), 2);

        table.clear();
        assert_eq!(table.active_count(), 0);
        assert!(table.get(1).is_none());
        assert!(*cancel1.borrow());
        assert!(*cancel2.borrow());
    }
}
