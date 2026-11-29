// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::Instant,
};

pub fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}
pub fn public_peer(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v) if public_v4(v))
}

// 固定容量令牌桶，超额丢弃UDP，不建立无界等待队列。
pub struct Bucket {
    at: Instant,
    bytes: f64,
    packets: f64,
    byte_rate: u64,
    packet_rate: u64,
}
impl Bucket {
    pub fn new(byte_rate: u64, packet_rate: u64) -> Self {
        Self {
            at: Instant::now(),
            bytes: byte_rate as f64,
            packets: packet_rate as f64,
            byte_rate,
            packet_rate,
        }
    }
    pub fn take(&mut self, bytes: usize) -> bool {
        let elapsed = self.at.elapsed().as_secs_f64();
        self.at = Instant::now();
        self.bytes = (self.bytes + elapsed * self.byte_rate as f64).min(self.byte_rate as f64);
        self.packets =
            (self.packets + elapsed * self.packet_rate as f64).min(self.packet_rate as f64);
        if self.bytes < bytes as f64 || self.packets < 1.0 {
            return false;
        }
        self.bytes -= bytes as f64;
        self.packets -= 1.0;
        true
    }
}
#[derive(Default)]
pub struct Quotas {
    total: usize,
    devices: HashMap<String, usize>,
    accounts: HashMap<String, usize>,
}
pub struct Slot {
    quotas: Arc<Mutex<Quotas>>,
    device: String,
    account: String,
}
impl Quotas {
    pub fn reserve(quotas: &Arc<Mutex<Self>>, device: &str, account: &str) -> Option<Slot> {
        let mut q = quotas.lock().unwrap();
        if q.total >= 128
            || q.devices.get(device).copied().unwrap_or(0) >= 2
            || q.accounts.get(account).copied().unwrap_or(0) >= 20
        {
            return None;
        }
        q.total += 1;
        *q.devices.entry(device.into()).or_default() += 1;
        *q.accounts.entry(account.into()).or_default() += 1;
        Some(Slot {
            quotas: quotas.clone(),
            device: device.into(),
            account: account.into(),
        })
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        let mut q = self.quotas.lock().unwrap();
        q.total -= 1;
        if let Some(n) = q.devices.get_mut(&self.device) {
            *n -= 1;
            if *n == 0 {
                q.devices.remove(&self.device);
            }
        }
        if let Some(n) = q.accounts.get_mut(&self.account) {
            *n -= 1;
            if *n == 0 {
                q.accounts.remove(&self.account);
            }
        }
    }
}
