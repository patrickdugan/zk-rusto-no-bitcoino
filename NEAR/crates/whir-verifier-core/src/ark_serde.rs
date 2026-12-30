//! Serde byte encoding helper used by `FieldInfo` in CBOR/JSON serialization.

use serde::{de::Error as _, Deserialize as _, Deserializer, Serializer};

pub mod bytes {
    use super::*;

    pub fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            let hex = hex::encode(value);
            serializer.serialize_str(&hex)
        } else {
            serializer.serialize_bytes(value)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let hex = String::deserialize(deserializer)?;
            hex::decode(hex)
                .map_err(|e| D::Error::custom(format!("while deserializing bytes: {e}")))
        } else {
            <Vec<u8>>::deserialize(deserializer)
        }
    }
}
