// SPDX-License-Identifier: AGPL-3.0-only
use crate::error::{ApiError, ApiResult};
use argon2::{
    Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version,
    password_hash::{PasswordHash, SaltString},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
pub fn random<const N: usize>() -> ApiResult<[u8; N]> {
    let mut bytes = [0; N];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| ApiError::new(503, "FEATURE_UNAVAILABLE"))?;
    Ok(bytes)
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
pub fn id() -> ApiResult<String> {
    loop {
        let bytes = random::<16>()?;
        if bytes != [0; 16] {
            return Ok(hex(&bytes));
        }
    }
}
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn decode<const N: usize>(text: &str) -> ApiResult<[u8; N]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| ApiError::invalid())?;
    if b64(&bytes) != text {
        return Err(ApiError::invalid());
    }
    bytes.try_into().map_err(|_| ApiError::invalid())
}
pub fn unhex(text: &str) -> ApiResult<Vec<u8>> {
    if text.len() % 2 != 0
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ApiError::invalid());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| ApiError::invalid()))
        .collect()
}
pub fn token(prefix: &str) -> ApiResult<String> {
    Ok(format!("{prefix}{}", b64(&random::<32>()?)))
}
pub fn device_code() -> ApiResult<String> {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    Ok(random::<10>()?
        .iter()
        .map(|b| ALPHABET[(b & 31) as usize] as char)
        .collect())
}
pub fn pairing_password() -> ApiResult<String> {
    const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const SPECIAL: &[u8] = b"!#$%&()*+,-./:;<=>?@[]^_{|}~";
    const ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~";
    let choose = |set: &[u8]| -> ApiResult<char> {
        Ok(set[(random::<1>()?[0] as usize) % set.len()] as char)
    };
    let mut chars = vec![choose(UPPER)?, choose(LOWER)?, choose(SPECIAL)?];
    for _ in 0..9 {
        chars.push(choose(ALL)?);
    }
    let order = random::<12>()?;
    for i in (1..chars.len()).rev() {
        chars.swap(i, order[i] as usize % (i + 1));
    }
    Ok(chars.into_iter().collect())
}
pub fn device_id(key: &[u8; 32]) -> String {
    digest(&[b"ornova/device/v0\0".as_slice(), key].concat())
}
pub fn public_key(text: &str) -> ApiResult<[u8; 32]> {
    let bytes = decode(text)?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| ApiError::invalid())?;
    if key.is_weak() {
        return Err(ApiError::invalid());
    }
    Ok(bytes)
}
pub fn verify(key: &str, input: &str, proof: &str) -> ApiResult<()> {
    let key = VerifyingKey::from_bytes(&public_key(key)?).map_err(|_| ApiError::invalid())?;
    let bytes = URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| ApiError::invalid())?;
    key.verify_strict(&bytes, &Signature::from_bytes(&decode(proof)?))
        .map_err(|_| ApiError::forbidden())
}
pub fn signing_input(
    instance: &str,
    origin: &str,
    account: &str,
    challenge: &str,
    nonce: &[u8; 32],
    expires: i64,
    device: &str,
    key: &[u8; 32],
) -> ApiResult<String> {
    let mut out = b"ornova/register/v0\0".to_vec();
    out.extend(unhex(instance)?);
    for text in [origin, account] {
        out.extend((text.len() as u16).to_be_bytes());
        out.extend(text.as_bytes());
    }
    out.extend(unhex(challenge)?);
    out.extend(nonce);
    out.extend((expires as u64).to_be_bytes());
    out.extend(unhex(device)?);
    out.extend(key);
    Ok(b64(&out))
}
fn kdf() -> Argon2<'static> {
    // 每次计算使用 64 MiB 内存、三轮迭代；HTTP 并发与数据库连接数另行设限。
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65536, 3, 1, Some(32)).unwrap(),
    )
}
pub async fn hash_password(password: String) -> ApiResult<String> {
    let salt = SaltString::encode_b64(&random::<16>()?)
        .map_err(|_| ApiError::new(500, "INTERNAL_ERROR"))?;
    tokio::task::spawn_blocking(move || {
        kdf()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|_| ApiError::new(500, "INTERNAL_ERROR"))
    })
    .await
    .map_err(|_| ApiError::new(500, "INTERNAL_ERROR"))?
}
pub async fn check_password(password: String, hash: String) -> ApiResult<bool> {
    tokio::task::spawn_blocking(move || {
        let hash = PasswordHash::new(&hash).map_err(|_| ApiError::new(503, "STORE_UNAVAILABLE"))?;
        Ok(kdf().verify_password(password.as_bytes(), &hash).is_ok())
    })
    .await
    .map_err(|_| ApiError::new(500, "INTERNAL_ERROR"))?
}

#[cfg(test)]
mod pairing_tests {
    #[test]
    fn generated_credentials_match_contract() {
        for _ in 0..64 {
            let code = super::device_code().unwrap();
            assert_eq!(code.len(), 10);
            assert!(
                code.bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            );
            let password = super::pairing_password().unwrap();
            assert_eq!(password.len(), 12);
            assert!(password.bytes().any(|c| c.is_ascii_uppercase()));
            assert!(password.bytes().any(|c| c.is_ascii_lowercase()));
            assert!(password.bytes().any(|c| c.is_ascii_punctuation()));
        }
    }
}
