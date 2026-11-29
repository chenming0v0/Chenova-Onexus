// SPDX-License-Identifier: AGPL-3.0-or-later

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub ed25519_pub: String,
    pub name: Option<String>,
    pub udp_port: u16,
    pub observed_ip: String,
    pub last_seen_at: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateRecord {
    #[serde(rename = "type")]
    pub kind: String,
    pub ip: String,
    pub port: u16,
    pub submitted_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub host_id: String,
    pub client_id: String,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub account_id: String,
    pub username: String,
    pub pw_hash: String,
    pub created_at: i64,
}

#[derive(Debug, Default)]
pub struct MemStore {
    pub devices: HashMap<String, DeviceRecord>,
    pub candidates: HashMap<String, Vec<CandidateRecord>>,
    pub sessions: HashMap<String, SessionRecord>,
    pub accounts: HashMap<String, AccountRecord>,
    pub username_index: HashMap<String, String>,
    pub account_devices: HashMap<String, String>,
    pub blacklist: HashSet<String>,
}

impl MemStore {
    pub fn purge_expired(&mut self, now: i64) {
        self.sessions.retain(|_, session| session.expires_at > now);
        for candidates in self.candidates.values_mut() {
            candidates.retain(|candidate| now - candidate.submitted_at <= 120);
        }
    }
}
