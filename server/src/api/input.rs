// SPDX-License-Identifier: AGPL-3.0-only
use crate::error::{ApiError, ApiResult};
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

// 在转为 Value 之前拒绝所有层级重复键，避免解析器覆盖原值。
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Strict;
        impl<'de> Visitor<'de> for Strict {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Unique(Value::Number(n)))
                    .ok_or_else(|| E::custom("number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut result = Vec::new();
                while let Some(item) = seq.next_element::<Unique>()? {
                    result.push(item.0);
                }
                Ok(Unique(Value::Array(result)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut result = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if result.contains_key(&key) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    result.insert(key, map.next_value::<Unique>()?.0);
                }
                Ok(Unique(Value::Object(result)))
            }
        }
        deserializer.deserialize_any(Strict)
    }
}
pub fn parse(bytes: &[u8]) -> ApiResult<Value> {
    serde_json::from_slice::<Unique>(bytes)
        .map(|v| v.0)
        .map_err(|_| ApiError::invalid())
}
pub fn fields<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> ApiResult<&'a Map<String, Value>> {
    let map = value.as_object().ok_or_else(ApiError::invalid)?;
    if required.iter().any(|k| !map.contains_key(*k))
        || map
            .keys()
            .any(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        return Err(ApiError::invalid());
    }
    Ok(map)
}
pub fn string<'a>(value: &'a Value, key: &str) -> ApiResult<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(ApiError::invalid)
}
pub fn number(value: &Value, key: &str, min: i64, max: i64) -> ApiResult<i64> {
    let n = value
        .get(key)
        .and_then(Value::as_i64)
        .ok_or_else(ApiError::invalid)?;
    if n < min || n > max {
        Err(ApiError::invalid())
    } else {
        Ok(n)
    }
}
pub fn choice<'a>(value: &'a Value, key: &str, choices: &[&str]) -> ApiResult<&'a str> {
    let text = string(value, key)?;
    if choices.contains(&text) {
        Ok(text)
    } else {
        Err(ApiError::invalid())
    }
}
pub fn identifier(text: &str, size: usize) -> ApiResult<()> {
    if text.len() != size
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || (size == 32 && text.bytes().all(|b| b == b'0'))
    {
        Err(ApiError::invalid())
    } else {
        Ok(())
    }
}
pub fn password(value: &Value) -> ApiResult<String> {
    let text = string(value, "password")?;
    if !(10..=128).contains(&text.chars().count()) {
        return Err(ApiError::invalid());
    }
    Ok(text.to_owned())
}
// 登录保留原有密码；新增强度要求只用于创建账号。
pub fn registration_password(value: &Value) -> ApiResult<String> {
    let text = password(value)?;
    if !text.bytes().any(|b| b.is_ascii_uppercase())
        || !text.bytes().any(|b| b.is_ascii_lowercase())
        || !text.bytes().any(|b| b.is_ascii_punctuation())
    {
        return Err(ApiError::invalid());
    }
    Ok(text)
}
pub fn device_code<'a>(value: &'a Value, key: &str) -> ApiResult<&'a str> {
    let text = string(value, key)?;
    if text.len() != 10
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
    {
        return Err(ApiError::invalid());
    }
    Ok(text)
}
pub fn pairing_password(value: &Value) -> ApiResult<String> {
    let text = string(value, "pairing_password")?;
    if !(12..=128).contains(&text.chars().count())
        || !text.bytes().any(|b| b.is_ascii_uppercase())
        || !text.bytes().any(|b| b.is_ascii_lowercase())
        || !text.bytes().any(|b| b.is_ascii_punctuation())
    {
        return Err(ApiError::invalid());
    }
    Ok(text.to_owned())
}
pub fn username(value: &Value) -> ApiResult<&str> {
    let text = string(value, "username")?;
    if !(3..=32).contains(&text.len())
        || !text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ApiError::invalid());
    }
    Ok(text)
}
pub fn display(value: &Value) -> ApiResult<&str> {
    let text = string(value, "display_name")?;
    if text.is_empty() || text.chars().count() > 64 || text.len() > 128 {
        return Err(ApiError::invalid());
    }
    Ok(text)
}
pub fn identity(value: &Value) -> ApiResult<(&str, &str)> {
    let id = string(value, "device_id")?;
    identifier(id, 64)?;
    let identity = value.get("identity_key").ok_or_else(ApiError::invalid)?;
    fields(identity, &["algorithm", "public_key"], &[])?;
    choice(identity, "algorithm", &["Ed25519"])?;
    let public = string(identity, "public_key")?;
    if crate::crypto::device_id(&crate::crypto::public_key(public)?) != id {
        return Err(ApiError::invalid());
    }
    Ok((id, public))
}
pub fn transport_identity(value: &Value, device: &str) -> ApiResult<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    fields(
        value,
        &[
            "profile",
            "root_certificate_der",
            "root_certificate_sha256",
            "server_name",
        ],
        &[],
    )?;
    choice(value, "profile", &["quic-v1-x509/1"])?;
    let encoded = string(value, "root_certificate_der")?;
    if encoded.len() > 2731 {
        return Err(ApiError::invalid());
    }
    let der = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ApiError::invalid())?;
    let hash = string(value, "root_certificate_sha256")?;
    identifier(hash, 64)?;
    let name = string(value, "server_name")?;
    if der.is_empty()
        || der.len() > 2048
        || crate::crypto::b64(&der) != encoded
        || crate::crypto::digest(&der) != hash
        || name
            != format!(
                "d-{}.{}.devices.ornova.invalid",
                &device[..32],
                &device[32..]
            )
    {
        return Err(ApiError::invalid());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registration_password_policy_and_login_compatibility() {
        for text in [
            "Abcdefghi!".to_owned(),
            "Abcdefghi.".to_owned(),
            format!("Ab!{}", "x".repeat(125)),
            format!("Ab!{}", "😀".repeat(7)),
            " Abcdefg! ".to_owned(),
        ] {
            let value = serde_json::json!({"password": text});
            assert_eq!(registration_password(&value).unwrap(), text);
            assert_eq!(password(&value).unwrap(), text);
        }
        for text in [
            "Abcdefgh!".to_owned(),
            format!("Ab!{}", "x".repeat(126)),
            "abcdefghi!".to_owned(),
            "ABCDEFGHI!".to_owned(),
            "Abcdefghij".to_owned(),
            "Abcdefghi ".to_owned(),
            "Abcdefghi。".to_owned(),
        ] {
            assert!(registration_password(&serde_json::json!({"password": text})).is_err());
        }
        let legacy = serde_json::json!({"password": "legacy-password-12"});
        assert!(registration_password(&legacy).is_err());
        assert!(password(&legacy).is_ok());
    }

    #[test]
    fn pairing_password_requires_length_and_character_classes() {
        for password in ["Link-Pair.7x", "ABcd!1234567"] {
            assert_eq!(
                pairing_password(&serde_json::json!({"pairing_password": password})).unwrap(),
                password
            );
        }
        for password in [
            "Short!aA",
            "alllowercase!",
            "ALLUPPERCASE!",
            "NoSpecialChars12",
        ] {
            assert!(pairing_password(&serde_json::json!({"pairing_password": password})).is_err());
        }
    }

    #[test]
    fn duplicate_keys_rejected() {
        assert!(parse(br#"{"a":{"k":1,"k":2}}"#).is_err());
        assert!(parse(br#"{"a":1,"b":[true,null]}"#).is_ok());
    }
}
