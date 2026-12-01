pub mod cookie_ack;
pub mod cookie_echo;
pub mod data;
pub mod init;
pub mod init_ack;
pub mod sack;

use anyhow::Result;
use mini_webrtc_derive::TryFromPrimitive;
use tracing::warn;

use crate::{
    common::{
        buffer::{BufReader, BufWriter, RefBufWriter},
        error::MiniWebrtcRsError,
    },
    sctp::chunk::{
        cookie_echo::{CookieEchoChunk, CookieEchoChunkValue},
        data::{DataChunk, DataChunkValue},
        init::{InitChunk, InitChunkValue},
        sack::{SackChunk, SackChunkValue},
    },
};

#[derive(TryFromPrimitive)]
#[try_from(type = "u8")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChunkType {
    Data = 0,
    Init = 1,
    InitAck = 2,
    Sack = 3,
    Heartbeat = 4,
    HeartbeatAck = 5,
    Abort = 6,
    Shutdown = 7,
    ShutdownAck = 8,
    Error = 9,
    CookieEcho = 10,
    CookieAck = 11,
    ShutdownComplete = 14,
}

impl From<ChunkType> for u8 {
    fn from(value: ChunkType) -> Self {
        value as u8
    }
}

#[derive(Debug)]
pub enum Chunk {
    Data(DataChunk),
    Init(InitChunk),
    CookieEcho(CookieEchoChunk),
    Sack(SackChunk),
    /// HEARTBEAT; carries the raw chunk value (the Heartbeat Info parameter),
    /// which is echoed back verbatim in a HEARTBEAT ACK.
    Heartbeat(Vec<u8>),
    Abort,
    /// Any other chunk type; carries the raw type byte.
    NotImplemented(u8),
}

impl Chunk {
    /// Decodes one chunk and always leaves `reader` at the start of the next
    /// one (the chunk length rounded up to 4 bytes), even for unknown chunk
    /// types, chunks with trailing parameters (INIT) or padded values (DATA).
    pub fn decode(reader: &mut BufReader) -> Result<Self, MiniWebrtcRsError> {
        let start = reader.pos;
        if reader.rest_len() < CHUNK_HEADER_LENGTH_IN_BYTES {
            return Err(MiniWebrtcRsError::BufferOutOfIndexError {
                pos: start,
                len: reader.buf.len(),
            });
        }
        let raw_type = reader.buf[start];
        let chunk_length = u16::from_be_bytes([reader.buf[start + 2], reader.buf[start + 3]]);
        if (chunk_length as usize) < CHUNK_HEADER_LENGTH_IN_BYTES
            || start + chunk_length as usize > reader.buf.len()
        {
            return Err(MiniWebrtcRsError::BufferOutOfIndexError {
                pos: start,
                len: reader.buf.len(),
            });
        }
        let value_end = start + chunk_length as usize;
        let next_chunk = (start + ((chunk_length as usize + 3) & !3)).min(reader.buf.len());

        let chunk = Self::decode_known(reader, raw_type, value_end);
        reader.pos = next_chunk;
        chunk
    }

    fn decode_known(
        reader: &mut BufReader,
        raw_type: u8,
        value_end: usize,
    ) -> Result<Self, MiniWebrtcRsError> {
        let Ok(chunk_type) = ChunkType::try_from(raw_type) else {
            return Ok(Chunk::NotImplemented(raw_type));
        };
        match chunk_type {
            ChunkType::Data => {
                let header = ChunkHeader::decode(reader)?;
                let value = DataChunkValue::decode(
                    reader,
                    header.chunk_length - CHUNK_HEADER_LENGTH_IN_BYTES as u16,
                )?;
                Ok(Chunk::Data(DataChunk::new(Some(header), value)))
            }
            ChunkType::Init => {
                let header = ChunkHeader::decode(reader)?;
                let value = InitChunkValue::decode(reader)?;
                Ok(Chunk::Init(InitChunk { header, value }))
            }
            ChunkType::CookieEcho => {
                let header = ChunkHeader::decode(reader)?;
                let cookie_length = header.chunk_length - CHUNK_HEADER_LENGTH_IN_BYTES as u16;
                let value = CookieEchoChunkValue::decode(reader, cookie_length)?;
                Ok(Chunk::CookieEcho(CookieEchoChunk { header, value }))
            }
            ChunkType::Sack => {
                let header = ChunkHeader::decode(reader)?;
                let value = SackChunkValue::decode(reader)?;
                Ok(Chunk::Sack(SackChunk::new(Some(header), value)))
            }
            ChunkType::Heartbeat => {
                let value_start = reader.pos + CHUNK_HEADER_LENGTH_IN_BYTES;
                Ok(Chunk::Heartbeat(reader.buf[value_start..value_end].to_vec()))
            }
            ChunkType::Abort => Ok(Chunk::Abort),
            other => Ok(Chunk::NotImplemented(other.into())),
        }
    }
}

/// Encodes a HEARTBEAT ACK echoing the Heartbeat Info of a received HEARTBEAT.
pub fn encode_heartbeat_ack(heartbeat_value: &[u8]) -> Vec<u8> {
    let chunk_length = (CHUNK_HEADER_LENGTH_IN_BYTES + heartbeat_value.len()) as u16;
    let header = ChunkHeader::new(ChunkType::HeartbeatAck, 0, chunk_length);
    let mut writer = BufWriter::new();
    writer.write_bytes(&header.raw);
    writer.write_bytes(heartbeat_value);
    let padding = (4 - (chunk_length as usize % 4)) % 4;
    for _ in 0..padding {
        writer.write_u8(0);
    }
    writer.buf()
}

pub const CHUNK_HEADER_LENGTH_IN_BYTES: usize = 4;

#[derive(Debug)]
pub struct ChunkHeader {
    pub chunk_type: ChunkType,
    pub chunk_flags: u8,
    pub chunk_length: u16,
    pub raw: Vec<u8>,
}

impl ChunkHeader {
    pub fn new(chunk_type: ChunkType, chunk_flags: u8, chunk_length: u16) -> Self {
        let mut writer = BufWriter::new();
        writer.write_u8(chunk_type.into());
        writer.write_u8(chunk_flags);
        writer.write_u16(chunk_length);
        Self {
            chunk_type,
            chunk_flags,
            chunk_length,
            raw: writer.buf(),
        }
    }

    pub fn update_chunk_length(&mut self, chunk_length: u16) {
        self.chunk_length = chunk_length;

        let mut writer = RefBufWriter::new(&mut self.raw);
        writer.write_u16_at(chunk_length, 2);
    }

    pub fn decode(reader: &mut BufReader) -> Result<Self, MiniWebrtcRsError> {
        reader.start();
        let chunk_type = ChunkType::try_from(reader.read_u8()?)?;
        let chunk_flags = reader.read_u8()?;
        let chunk_length = reader.read_u16()?;
        let raw = reader.clone_from_start();

        Ok(Self {
            chunk_type,
            chunk_flags,
            chunk_length,
            raw,
        })
    }
}

pub trait ChunkTrait {
    fn get_chunk_type(&self) -> ChunkType;
    fn get_chunk_length(&self) -> u16;
}

pub const COOKIE_LENGTH_IN_BYTES: u16 = 32;

#[derive(Debug, Clone)]
pub enum ChunkParam {
    StateCookie(Vec<u8>),
    ForwardTsn,
    Unsupported(u16),
}

impl From<ChunkParam> for Vec<u8> {
    fn from(value: ChunkParam) -> Self {
        let mut writer = BufWriter::new();
        match value {
            ChunkParam::StateCookie(cookie) => {
                writer.write_u16(7);
                // Parameter Length includes the 4-byte type+length header.
                writer.write_u16((4 + cookie.len()) as u16);
                writer.write_bytes(&cookie);
            }
            ChunkParam::ForwardTsn => {
                // https://datatracker.ietf.org/doc/html/rfc3758#section-3.1
                writer.write_u16(49152);
                writer.write_u16(4);
            }
            _ => {
                warn!("unsupported chunk params: {:?}", value);
            }
        }
        writer.buf()
    }
}

impl ChunkParam {
    pub fn encode(&self, writer: &mut BufWriter) {
        match self {
            ChunkParam::StateCookie(cookie) => {
                writer.write_u16(7);
                // Parameter Length includes the 4-byte type+length header.
                writer.write_u16((4 + cookie.len()) as u16);
                writer.write_bytes(cookie);
            }
            ChunkParam::ForwardTsn => {
                // https://datatracker.ietf.org/doc/html/rfc3758#section-3.1
                writer.write_u16(49152);
                writer.write_u16(4);
            }
            _ => {}
        }
    }

    pub fn decode(reader: &mut BufReader) -> Result<Self, MiniWebrtcRsError> {
        let param_type = reader.read_u16()?;
        // Length includes the 4-byte type+length header; the value is the rest.
        let length = reader.read_u16()?;
        let value_len = (length as usize).saturating_sub(4);
        let mut value = vec![0u8; value_len];
        reader.read_exact(&mut value)?;

        match param_type {
            7 => Ok(ChunkParam::StateCookie(value)),
            n => Ok(ChunkParam::Unsupported(n)),
        }
    }
}
