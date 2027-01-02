use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const AUDIO_CARD_KIND: &str = "audio_card";
pub const CAPTURE_ENDPOINT_KIND: &str = "capture_endpoint";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdError {
    Length,
    Character,
    Entropy,
}

impl fmt::Display for IdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdError::Length => formatter.write_str("128-bit identifier must be 32 hex characters"),
            IdError::Character => {
                formatter.write_str("128-bit identifier must be lowercase hexadecimal")
            }
            IdError::Entropy => formatter.write_str("kernel random source is unavailable"),
        }
    }
}

impl std::error::Error for IdError {}

/// A 128-bit opaque identifier whose wire form is 32 lowercase hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpaqueId([u8; 16]);

impl OpaqueId {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn parse(text: &str) -> Result<Self, IdError> {
        if text.len() != 32 {
            return Err(IdError::Length);
        }
        let raw = text.as_bytes();
        let mut bytes = [0u8; 16];
        for index in 0..16 {
            let high = hex_digit(raw[index * 2]).ok_or(IdError::Character)?;
            let low = hex_digit(raw[index * 2 + 1]).ok_or(IdError::Character)?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }

    pub fn to_hex(self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut text = String::with_capacity(32);
        for byte in self.0 {
            text.push(DIGITS[(byte >> 4) as usize] as char);
            text.push(DIGITS[(byte & 0x0f) as usize] as char);
        }
        text
    }

    pub fn random() -> Result<Self, IdError> {
        let mut bytes = [0u8; 16];
        let mut filled = 0usize;
        while filled < bytes.len() {
            let remaining = bytes.len() - filled;
            let result = unsafe {
                libc::getrandom(
                    bytes[filled..].as_mut_ptr() as *mut libc::c_void,
                    remaining,
                    0,
                )
            };
            if result < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(IdError::Entropy);
            }
            filled += result as usize;
        }
        Ok(Self(bytes))
    }
}

pub trait IdGenerator: Send + Sync {
    fn next(&self) -> Result<OpaqueId, IdError>;
}

pub struct OsIdGenerator;

impl IdGenerator for OsIdGenerator {
    fn next(&self) -> Result<OpaqueId, IdError> {
        OpaqueId::random()
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl fmt::Display for OpaqueId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl FromStr for OpaqueId {
    type Err = IdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl Serialize for OpaqueId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for OpaqueId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// C-R2 reference: both `id` and `generation` are 128-bit opaque identifiers
/// represented on the wire as 32 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub kind: String,
    pub id: OpaqueId,
    pub generation: OpaqueId,
}

impl Reference {
    pub fn audio_card(id: OpaqueId, generation: OpaqueId) -> Self {
        Self {
            kind: AUDIO_CARD_KIND.to_string(),
            id,
            generation,
        }
    }

    pub fn capture_endpoint(id: OpaqueId, generation: OpaqueId) -> Self {
        Self {
            kind: CAPTURE_ENDPOINT_KIND.to_string(),
            id,
            generation,
        }
    }

    pub fn is_well_formed(&self) -> bool {
        !self.kind.is_empty() && !self.kind.chars().any(|ch| ch.is_control())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_id_round_trips_canonical_lowercase_hex() {
        let text = "00112233445566778899aabbccddeeff";
        let id = OpaqueId::parse(text).expect("canonical identifier");
        assert_eq!(id.to_hex(), text);
        let json = serde_json::to_string(&id).expect("serialize");
        assert_eq!(json, format!("\"{text}\""));
        let parsed: OpaqueId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, id);
    }

    #[test]
    fn opaque_id_rejects_uppercase_short_and_non_hex_forms() {
        assert_eq!(OpaqueId::parse(&"A".repeat(32)), Err(IdError::Character));
        assert_eq!(OpaqueId::parse(&"0".repeat(31)), Err(IdError::Length));
        assert_eq!(OpaqueId::parse(&"0".repeat(33)), Err(IdError::Length));
        assert_eq!(
            OpaqueId::parse(&format!("{}g", "0".repeat(31))),
            Err(IdError::Character)
        );
    }

    #[test]
    fn reference_requires_128_bit_id_and_generation() {
        let id = OpaqueId::parse("0102030405060708090a0b0c0d0e0f10").expect("id");
        let generation = OpaqueId::parse("1112131415161718191a1b1c1d1e1f20").expect("generation");
        let reference = Reference::audio_card(id, generation);
        assert!(reference.is_well_formed());
        let encoded = serde_json::to_string(&reference).expect("json");
        let decoded: Reference = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, reference);

        for bad_id in [
            "card-58",
            "0102030405060708090a0b0c0d0e0f1",
            "ABCDEF0123456789abcdef0123456789",
        ] {
            let raw = format!(
                "{{\"kind\":\"audio_card\",\"id\":\"{bad_id}\",\"generation\":\"{}\"}}",
                generation.to_hex()
            );
            assert!(
                serde_json::from_str::<Reference>(&raw).is_err(),
                "id {bad_id} accepted"
            );
        }
        for bad_generation in [
            "pw-dev-58-5",
            "0102030405060708090a0b0c0d0e0f1",
            "ABCDEF0123456789abcdef0123456789",
        ] {
            let raw = format!(
                "{{\"kind\":\"audio_card\",\"id\":\"{}\",\"generation\":\"{bad_generation}\"}}",
                id.to_hex()
            );
            assert!(
                serde_json::from_str::<Reference>(&raw).is_err(),
                "generation {bad_generation} accepted"
            );
        }
    }
}
