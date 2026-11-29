// SPDX-License-Identifier: AGPL-3.0-or-later
// API 类型定义，唯一事实源：api/openapi.yaml

export interface Env {
  DB: D1Database;
  KV: KVNamespace;
  TICKET_SECRET: string;
  ENV: string;
}

export interface RegisterRequest {
  device_id: string;
  ed25519_pub: string;
  name?: string;
  udp_port: number;
}

export interface RegisterResponse {
  ticket: string;
  expires_in: number;
  observed_addr: string;
  server_time: string;
}

export interface Candidate {
  type: "srflx" | "local";
  ip: string;
  port: number;
}

export interface AddressRequest {
  target_device_id: string;
}

export interface PeerInfo {
  device_id: string;
  ed25519_pub: string;
  name?: string;
  online: boolean;
  candidates: Candidate[];
}

export interface AddressResponse {
  target: PeerInfo;
}

export interface CandidatesRequest {
  candidates: Candidate[];
}

export interface CandidatesResponse {
  peer_candidates: Candidate[];
}

export interface SessionRequest {
  target_device_id: string;
  local_candidates: Candidate[];
}

export interface SessionResponse {
  session_id: string;
  expires_in: number;
}

export interface AccountRegisterRequest {
  username: string;
  password: string;
}

export interface AccountRegisterResponse {
  account_id: string;
}

export interface AccountLoginRequest {
  username: string;
  password: string;
}

export interface AccountLoginResponse {
  account_id: string;
  session_token: string;
  expires_in: number;
}

export interface BindDeviceRequest {
  device_id: string;
}

export interface TicketContext {
  deviceId: string;
}

export interface SessionContext {
  accountId: string;
}
