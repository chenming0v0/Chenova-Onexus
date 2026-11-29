// SPDX-License-Identifier: AGPL-3.0-or-later
//! 打洞协调（M1.5）：按 session_id 向双方互发对端地址。M1 只保留接口。

#[derive(Debug, Clone)]
pub struct PeerEndpoint {
    pub ip: String,
    pub port: u16,
}

pub trait PunchCoordinator: Send + Sync {
    fn register_endpoint(&self, session_id: &str, endpoint: PeerEndpoint);
    fn take_peer(&self, session_id: &str) -> Option<PeerEndpoint>;
}

#[derive(Debug, Default)]
pub struct MemoryPunchCoordinator;

impl PunchCoordinator for MemoryPunchCoordinator {
    fn register_endpoint(&self, _session_id: &str, _endpoint: PeerEndpoint) {
        // M1.5 实现：保存并比对双方端点，触发互发
    }

    fn take_peer(&self, _session_id: &str) -> Option<PeerEndpoint> {
        None
    }
}
