use anyhow::{Result, anyhow};
use crc::{CRC_32_ISO_HDLC, Crc};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rand::Rng;
use sha1::Sha1;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::net::UdpSocket;
use tokio::time::{Duration, timeout};
use tracing::info;

use crate::common::buffer::{BufReader, BufWriter};
use crate::ice::{generate_ice_pwd, generate_ice_ufrag};
use mini_webrtc_derive::{FromPrimitive, TryFromPrimitive};

type HmacSha1 = Hmac<Sha1>;

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha1>::new_from_slice(key).expect("invalid HMAC-SHA1 key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub const HEADER_BYTES: usize = 20;

pub const MAGIC_COOKIE: u32 = 0x2112A442;

const METHOD_A_BITS: u16 = 0xf; // 0b0000000000001111
const METHOD_B_BITS: u16 = 0x70; // 0b0000000001110000
const METHOD_D_BITS: u16 = 0xf80; // 0b0000111110000000

const METHOD_B_SHIFT: u16 = 1;
const METHOD_D_SHIFT: u16 = 2;

const C0_BIT: u16 = 0x01;
const C1_BIT: u16 = 0x02;

const C0_SHIFT: u16 = 4;
const C1_SHIFT: u16 = 7;

pub const TRANSACTION_ID_BYTES: usize = 12;

const ATTRIBUTE_HEADER_BYTES: usize = 4;
const HMAC_SIGNATURE_BYTES: usize = 20;
const FINGERPRINT_BYTES: usize = 4;
const FINGERPRINT_XOR_MASK: u32 = 0x5354554e;

pub struct StunMessage {
    pub message_type: StunMessageType,
    pub transaction_id: Vec<u8>, // 12 bytes
    pub attributes: HashMap<AttributeType, Attribute>,
    pub raw: Vec<u8>,
}

impl StunMessage {
    pub fn is_stun_message(buf: &[u8]) -> bool {
        if buf.len() < HEADER_BYTES {
            return false;
        }

        // RFC 5389: first two bits are zero and magic cookie is at bytes 4..8.
        if (buf[0] & 0b1100_0000) != 0 {
            return false;
        }

        let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        cookie == MAGIC_COOKIE
    }

    pub fn verify_message_integrity(&self, pwd: String) -> Result<bool> {
        let message_integrity = self
            .attributes
            .get(&AttributeType::MessageIntegrity)
            .ok_or(anyhow!("message integrity attribute does not exist."))?;

        if message_integrity.value.len() != HMAC_SIGNATURE_BYTES {
            return Ok(false);
        }

        let mi_offset = message_integrity.offset_in_message;
        if message_integrity.offset_in_message < HEADER_BYTES {
            return Err(anyhow!(
                "invalid message integrity offset; offset={}",
                message_integrity.offset_in_message
            ));
        }

        let mi_end =
            message_integrity.offset_in_message + ATTRIBUTE_HEADER_BYTES + HMAC_SIGNATURE_BYTES;
        if mi_end > self.raw.len() {
            return Err(anyhow!(
                "invalid message integrity offset; offset={}, packet_len={}",
                message_integrity.offset_in_message,
                self.raw.len()
            ));
        }

        // RFC 5389 canonical: HMAC input is bytes before MESSAGE-INTEGRITY attribute,
        // while header length includes MESSAGE-INTEGRITY itself.
        let mut raw_message = self.raw[0..mi_offset].to_vec();
        let message_length = mi_end - HEADER_BYTES;
        raw_message[2] = (message_length >> 8) as u8;
        raw_message[3] = message_length as u8;

        let calculated_message_integrity = hmac_sha1(pwd.as_bytes(), &raw_message);
        Ok(calculated_message_integrity == message_integrity.value)
    }

    pub fn decode(reader: &mut BufReader) -> Result<Self> {
        // message type
        // class
        let message_type_u16 = reader.read_u16()?;
        let c0 = (message_type_u16 >> C0_SHIFT) & C0_BIT;
        let c1 = (message_type_u16 >> C1_SHIFT) & C1_BIT;
        let class = c0 + c1;
        // method
        let a = message_type_u16 & METHOD_A_BITS;
        let b = (message_type_u16 >> METHOD_B_SHIFT) & METHOD_B_BITS;
        let d = (message_type_u16 >> METHOD_D_SHIFT) & METHOD_D_BITS;
        let method = a + b + d;

        let message_type = StunMessageType {
            class: StunMessageClass::try_from(class)?,
            method: StunMessageMethod::try_from(method)?,
        };

        let message_length = reader.read_u16()? as usize;
        let _magic_cookie = reader.read_u32()?;

        if HEADER_BYTES + message_length > reader.buf.len() {
            return Err(anyhow!(
                "invalid stun message length; message_length={}, packet_len={}",
                message_length,
                reader.buf.len()
            ));
        }

        let mut transaction_id = vec![0u8; TRANSACTION_ID_BYTES];
        reader.read_exact(&mut transaction_id)?;

        let mut attributes: HashMap<AttributeType, Attribute> = HashMap::new();

        let mut remaining = message_length;
        while remaining > 0 {
            if remaining < ATTRIBUTE_HEADER_BYTES {
                return Err(anyhow!(
                    "invalid stun attribute section length; remaining={remaining}"
                ));
            }

            let offset = reader.pos;
            let attr_type = AttributeType::from(reader.read_u16()?);
            let attr_length = reader.read_u16()? as usize;
            remaining -= ATTRIBUTE_HEADER_BYTES;

            if attr_length > remaining {
                return Err(anyhow!(
                    "invalid stun attribute length; attr_length={}, remaining={}",
                    attr_length,
                    remaining
                ));
            }

            let mut attr_value = vec![0u8; attr_length as usize];
            reader.read_exact(&mut attr_value)?;
            remaining -= attr_length;

            let padding = (4 - (attr_length % 4)) % 4;
            if padding > remaining {
                return Err(anyhow!(
                    "invalid stun attribute padding; padding={}, remaining={}",
                    padding,
                    remaining
                ));
            }
            if padding > 0 {
                let mut padding_bytes = vec![0u8; padding];
                reader.read_exact(&mut padding_bytes)?;
                remaining -= padding;
            }

            attributes.insert(
                attr_type.clone(),
                Attribute {
                    attribute_type: attr_type,
                    value: attr_value,
                    offset_in_message: offset,
                },
            );
        }

        Ok(StunMessage {
            message_type,
            transaction_id,
            attributes,
            raw: reader.buf[..HEADER_BYTES + message_length].to_vec(),
        })
    }
}

#[derive(Clone, Copy)]
pub struct StunMessageType {
    pub method: StunMessageMethod,
    pub class: StunMessageClass,
}

#[derive(TryFromPrimitive, Clone, Copy)]
#[try_from(type = "u16")]
pub enum StunMessageMethod {
    Binding = 0x0001,
}

#[derive(TryFromPrimitive, Clone, Copy)]
#[try_from(type = "u16")]
pub enum StunMessageClass {
    Request = 0x00,
    Indication = 0x01,
    SuccessResponse = 0x02,
    ErrorResponse = 0x03,
}

#[derive(FromPrimitive, Eq, PartialEq, Hash, Clone, Copy)]
#[from(type = "u16", default = "Unsupported")]
pub enum AttributeType {
    Unsupported = 0x0000,
    Username = 0x0006,
    Password = 0x0007,
    MessageIntegrity = 0x0008,
    ErrorCode = 0x0009,
    UnknownAttributes = 0x000a,
    XorMappedAddress = 0x0020,
    // RFC 8445 §16.1
    Priority = 0x0024,
    UseCandidate = 0x0025,
    Fingerprint = 0x8028,
    IceControlled = 0x8029,
    IceControlling = 0x802A,
}

pub struct Attribute {
    pub attribute_type: AttributeType,
    pub value: Vec<u8>,
    pub offset_in_message: usize,
}

pub struct StunMessageBuilder {
    pub message_type: StunMessageType,
    pub transaction_id: Vec<u8>, // 12 bytes
    pub attributes: HashMap<AttributeType, Attribute>,
    pub writer: BufWriter,
}

impl StunMessageBuilder {
    pub fn new(message_type: StunMessageType, transaction_id: Vec<u8>) -> Self {
        let mut writer = BufWriter::new();

        let method = message_type.method as u16;
        let a = method & METHOD_A_BITS;
        let b = method & METHOD_B_BITS;
        let d = method & METHOD_D_BITS;
        let m = a + (b << METHOD_B_SHIFT) + (d << METHOD_D_SHIFT);

        let class = message_type.class as u16;
        let c0 = (class & C0_BIT) << C0_SHIFT;
        let c1 = (class & C1_BIT) << C1_SHIFT;
        let c = c0 + c1;

        writer.write_u16(m + c);
        writer.write_u16(0);
        writer.write_u32(MAGIC_COOKIE);
        writer.write_bytes(&transaction_id);

        Self {
            message_type,
            transaction_id,
            attributes: HashMap::new(),
            writer,
        }
    }

    pub fn write_message_length(&mut self, message_length: usize) {
        self.writer.write_u8_at((message_length >> 8) as u8, 2);
        self.writer.write_u8_at(message_length as u8, 3);
    }

    pub fn add_attr(mut self, attr_type: AttributeType, value: &[u8]) -> Self {
        self.attributes.insert(
            attr_type,
            Attribute {
                attribute_type: attr_type,
                value: value.to_vec(),
                offset_in_message: self.writer.buf_ref().len(),
            },
        );
        self.writer.write_u16(attr_type as u16);
        self.writer.write_u16(value.len() as u16);
        self.writer.write_bytes(&value);

        // STUN attributes are padded to 32-bit boundaries; padding is not
        // included in the attribute length field but is included in message length.
        let padding = (4 - (value.len() % 4)) % 4;
        if padding > 0 {
            self.writer.write_bytes(&vec![0u8; padding]);
        }

        self.write_message_length(self.len() - HEADER_BYTES);
        self
    }

    pub fn len(&self) -> usize {
        self.writer.buf_ref().len()
    }

    pub fn build_without_integrity(self) -> StunMessage {
        StunMessage {
            message_type: self.message_type,
            transaction_id: self.transaction_id,
            attributes: self.attributes,
            raw: self.writer.buf(),
        }
    }

    pub fn build(mut self, pwd: String) -> StunMessage {
        self = self.add_attr(
            AttributeType::MessageIntegrity,
            &vec![0u8; HMAC_SIGNATURE_BYTES],
        );

        let mi_offset = self
            .attributes
            .get(&AttributeType::MessageIntegrity)
            .map(|attribute| attribute.offset_in_message)
            .expect("temporary MESSAGE-INTEGRITY attribute should exist");

        // RFC 5389 canonical: HMAC input excludes MESSAGE-INTEGRITY attribute,
        // but length includes it.
        let message_length =
            mi_offset - HEADER_BYTES + ATTRIBUTE_HEADER_BYTES + HMAC_SIGNATURE_BYTES;
        self.write_message_length(message_length);

        let mut data = self.writer.buf();
        data.truncate(mi_offset);
        let message_integrity = hmac_sha1(pwd.as_bytes(), &data[..]);
        let mi_value_start = mi_offset + ATTRIBUTE_HEADER_BYTES;
        self.writer
            .write_bytes_at(&message_integrity, mi_value_start);
        self.attributes.insert(
            AttributeType::MessageIntegrity,
            Attribute {
                attribute_type: AttributeType::MessageIntegrity,
                value: message_integrity.clone(),
                offset_in_message: mi_offset,
            },
        );

        let message_length = self.len() - HEADER_BYTES + ATTRIBUTE_HEADER_BYTES + FINGERPRINT_BYTES;
        self.write_message_length(message_length);
        let checksum = Crc::<u32>::new(&CRC_32_ISO_HDLC).checksum(&self.writer.buf());

        self = self.add_attr(
            AttributeType::Fingerprint,
            &(checksum ^ FINGERPRINT_XOR_MASK).to_be_bytes(),
        );
        self.write_message_length(self.len() - HEADER_BYTES);

        StunMessage {
            message_type: self.message_type,
            transaction_id: self.transaction_id,
            attributes: self.attributes,
            raw: self.writer.buf(),
        }
    }
}

#[allow(dead_code)]
pub struct StunClient {
    pub to: SocketAddr,
    ufrag: String,
    pwd: String,
}

#[derive(TryFromPrimitive)]
#[try_from(type = "u8")]
pub enum IpFamily {
    V4 = 0x01,
    V6 = 0x02,
}

impl StunClient {
    pub fn new(to: SocketAddr) -> Self {
        Self {
            to,
            ufrag: generate_ice_ufrag(),
            pwd: generate_ice_pwd(),
        }
    }

    pub async fn binding_request(&self) -> Result<SocketAddr> {
        let transaction_id = generate_transaction_id();
        let request = StunMessageBuilder::new(
            StunMessageType {
                method: StunMessageMethod::Binding,
                class: StunMessageClass::Request,
            },
            transaction_id.clone(),
        )
        .build_without_integrity();

        let socket = UdpSocket::bind("0.0.0.0:0".parse::<SocketAddr>()?).await?;
        const MAX_DATAGRAM_SIZE: usize = 65_507;
        socket.connect(&self.to).await?;
        info!("stun client: socket connected");
        socket.send(&request.raw).await?;
        info!("stun client: sent a binding request.");
        let mut data = vec![0u8; MAX_DATAGRAM_SIZE];
        let length = timeout(Duration::from_secs(3), socket.recv(&mut data))
            .await
            .map_err(|_| anyhow!("stun recv timeout after 3s; server={}", self.to))??;
        info!("stun client: received data; length={length}");
        let data = data[..length].to_vec();

        let mut reader = BufReader::new(&data);
        let response = StunMessage::decode(&mut reader)?;
        let xor_mapped_address_attr = response
            .attributes
            .get(&AttributeType::XorMappedAddress)
            .ok_or(anyhow!("xor mapped address attribute not found."))?;

        let xor_mask = {
            let mut buf = MAGIC_COOKIE.to_be_bytes().to_vec();
            buf.extend_from_slice(&transaction_id);
            buf
        };

        let mut mapped_ip_addr: Vec<u8> = vec![];
        for i in 0..xor_mapped_address_attr.value.len() - 4 {
            mapped_ip_addr.push(xor_mapped_address_attr.value[i + 4] ^ xor_mask[i]);
        }
        let ip_family = IpFamily::try_from(xor_mapped_address_attr.value[1])?;
        let xor_port = u16::from_be_bytes(xor_mapped_address_attr.value[2..4].try_into()?);
        let port = xor_port ^ u16::from_be_bytes(xor_mask[..2].try_into()?);

        let sock_addr = match ip_family {
            IpFamily::V4 => {
                let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&mapped_ip_addr[..4])?);
                SocketAddr::from((ip, port))
            }
            IpFamily::V6 => {
                let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&mapped_ip_addr[..16])?);
                SocketAddr::from((ip, port))
            }
        };
        Ok(sock_addr)
    }
}

pub fn generate_transaction_id() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut transaction_id = [0u8; 12];
    rng.fill_bytes(&mut transaction_id);
    transaction_id.into()
}
