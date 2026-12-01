// SPDX-License-Identifier: AGPL-3.0-only
use crate::config::Config;
use serde_json::json;

fn config() -> Config {
    serde_json::from_value(json!({
        "https_origin": "https://onexus.example.invalid",
        "https_bind": "127.0.0.1:8443",
        "tls_cert": "unused.pem",
        "tls_key": "unused.key",
        "database": "unused.sqlite",
        "registration_mode": "closed",
        "invite_hashes": [],
        "punch_bind": "10.0.0.5:3479",
        "punch_ticket_secret": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "punch_public_endpoints": [{"host":"punch.example.invalid","port":443,"transport":"udp"}]
    }))
    .unwrap()
}

#[test]
fn public_identity_is_independent_of_private_bind() {
    let config = config();
    assert!(config.validate().is_ok());
}

#[test]
fn punch_requires_all_configuration_fields() {
    let mut config = config();
    config.punch_public_endpoints.clear();
    assert!(config.validate().is_err());
    config.punch_bind = None;
    config.punch_ticket_secret = None;
    assert!(config.validate().is_ok());
}

#[test]
fn secret_encoding_matches_cf_validation() {
    let mut config = config();
    for secret in ["invalid!", "AA==", ""] {
        config.punch_ticket_secret = Some(secret.into());
        assert!(config.validate().is_err());
    }
}

#[test]
fn turn_listener_and_allocation_conflicts_are_rejected() {
    let mut config = config();
    let public_ip = "11.76.0.1".parse().unwrap();
    config.relay = Some(crate::relay::config::RelayConfig::new(public_ip));
    for address in [
        "0.0.0.0:3478",
        "10.0.0.5:3478",
        "10.0.0.5:49152",
        "[::]:3478",
    ] {
        config.punch_bind = Some(address.parse().unwrap());
        assert!(config.validate().is_err());
    }
    config.punch_bind = Some("0.0.0.0:3479".parse().unwrap());
    assert!(config.validate().is_ok());
    config.relay.as_mut().unwrap().enabled = false;
    config.punch_bind = Some("0.0.0.0:3478".parse().unwrap());
    assert!(config.validate().is_ok());
}

#[test]
fn legacy_disabled_configuration_still_loads() {
    let mut value = serde_json::to_value(config()).unwrap();
    let object = value.as_object_mut().unwrap();
    for field in [
        "punch_bind",
        "punch_ticket_secret",
        "punch_public_endpoints",
    ] {
        object.remove(field);
    }
    let config: Config = serde_json::from_value(value).unwrap();
    assert!(config.validate().is_ok());
    assert!(config.punch_bind.is_none());
}
