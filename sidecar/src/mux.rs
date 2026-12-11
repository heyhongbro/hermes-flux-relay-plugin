use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU32, AtomicUsize, Ordering},
    Arc, Mutex,
};

use bytes::{BufMut, Bytes, BytesMut};
use hermes_relay_protocol::wire::{substream_frame::Payload, SubstreamFrame};
use hermes_relay_protocol::{DEFAULT_CHUNK_LEN, THROTTLED_CHUNK_LEN};
use prost::Message;
use tokio::sync::mpsc;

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

#[derive(Clone)]
pub struct PrioritizedMuxSender {
    ctrl_tx: mpsc::Sender<YamuxFrame>,
    high_tx: mpsc::Sender<YamuxFrame>,
    low_tx: mpsc::Sender<YamuxFrame>,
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
            low_tx,
            max_chunk_bytes: Arc::new(AtomicUsize::new(DEFAULT_CHUNK_LEN)),
            bulk_window_bytes: Arc::new(AtomicU32::new(DEFAULT_INITIAL_WINDOW)),
        }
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
        let tx = if high_priority {
            &self.high_tx
        } else {
            &self.low_tx
        };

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
            tx.send(yf).await.map_err(|_| ())?;
            offset = end;
        }
        Ok(())
    }

    pub async fn send_ack(&self, stream_id: u32) -> Result<(), ()> {
        let yf = YamuxFrame {
            frame_type: YAMUX_TYPE_WINDOW_UPDATE,
            flags: YAMUX_FLAG_ACK,
            stream_id,
            length: 0,
            data: Bytes::new(),
        };
        self.ctrl_tx.send(yf).await.map_err(|_| ())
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
        let yf = YamuxFrame {
            frame_type: YAMUX_TYPE_PING,
            flags: YAMUX_FLAG_ACK,
            stream_id: 0,
            length,
            data: Bytes::new(),
        };
        self.ctrl_tx.send(yf).await.map_err(|_| ())
    }

    pub async fn send_fin(&self, stream_id: u32, high_priority: bool) -> Result<(), ()> {
        let yf = YamuxFrame {
            frame_type: YAMUX_TYPE_DATA,
            flags: YAMUX_FLAG_FIN,
            stream_id,
            length: 0,
            data: Bytes::new(),
        };
        let tx = if high_priority { &self.high_tx } else { &self.low_tx };
        tx.send(yf).await.map_err(|_| ())
    }
}

pub enum StreamKind {
    Unknown,
    HttpReq,
    WsTunnel,
}

pub struct StreamDispatchTable {
    streams: Mutex<HashMap<u32, mpsc::Sender<(Bytes, bool)>>>,
    kinds: Mutex<HashMap<u32, bool>>, // true = high_priority
}

impl Default for StreamDispatchTable {
    fn default() -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            kinds: Mutex::new(HashMap::new()),
        }
    }
}

impl StreamDispatchTable {
    pub fn insert(&self, stream_id: u32, tx: mpsc::Sender<(Bytes, bool)>) {
        self.streams.lock().expect("streams").insert(stream_id, tx);
    }

    pub fn get(&self, stream_id: u32) -> Option<mpsc::Sender<(Bytes, bool)>> {
        self.streams.lock().expect("streams").get(&stream_id).cloned()
    }

    pub fn remove(&self, stream_id: u32) {
        self.streams.lock().expect("streams").remove(&stream_id);
        self.kinds.lock().expect("kinds").remove(&stream_id);
    }

    pub fn active_count(&self) -> usize {
        self.streams.lock().expect("streams").len()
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
