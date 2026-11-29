// SPDX-License-Identifier: AGPL-3.0-or-later
//! 中继占位：公益后端不提供中继（产品决策），自建版 M4 实现。

pub const RELAY_UNSUPPORTED: &str = "RELAY_UNSUPPORTED";

pub trait Relay: Send + Sync {
    fn supported(&self) -> bool;
}

#[derive(Debug, Default)]
pub struct NoRelay;

impl Relay for NoRelay {
    fn supported(&self) -> bool {
        false
    }
}
