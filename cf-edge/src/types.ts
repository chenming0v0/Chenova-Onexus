// SPDX-License-Identifier: AGPL-3.0-only
export interface Bindings {
  DB: D1Database;
  PUBLIC_CONFIG?: KVNamespace;
  PUBLIC_ORIGIN: string;
  REGISTRATION_MODE?: string;
  CORS_ORIGINS?: string;
  DEPLOYMENT_MODE?: string;
  PUNCH_ENABLED?: string;
  PUNCH_UDP_ENDPOINTS?: string;
  PUNCH_TICKET_SECRET?: string;
}
export interface Principal { kind: "account" | "device"; account_id: string; device_id: string | null; token_hash: string }
export interface Context { env: Bindings; request: Request; url: URL; now: number; requestId: string; principal?: Principal }
export interface AccountRow { account_id: string; username: string; created_at: number; salt: string; password_hash: string; state: string }
export interface DeviceRow { device_id: string; device_code: string; pairing_salt: string | null; pairing_hash: string | null; account_id: string; public_key: string; fingerprint: string; display_name: string; platform: string; created_at: number; revoked_at: number | null; lease_expires_at: number; listening_until: number; polling_until: number; pruned_through: string }
export interface IdentityInput { algorithm: "Ed25519"; public_key: string }
export interface DeviceTransportIdentity { profile:"quic-v1-x509/1"; root_certificate_der:string; root_certificate_sha256:string; server_name:string }
export interface Candidate { kind: "host" | "srflx" | "relay"; transport: "udp"; address: string; port: number; expires_at: number }
export interface UdpEndpoint { host: string; port: number; transport: "udp" }
export interface PunchGrantRequest { probe_public_key: string }
export type SessionGrant = "diagnostic_echo" | "media_session";
export interface SessionRow { coordination_expires_at:number|null; media_lease_max_expires_at:number|null; initiator_lease_expires_at:number|null; target_lease_expires_at:number|null; initiator_lease_generation:number; target_lease_generation:number; requested_grant: SessionGrant; session_id: string; account_id: string; initiator_id: string; target_id: string; state: string; revision: number; created_at: number; expires_at: number; terminal_at: number | null; context_id: string | null; admission_secret: string | null; admission_expires_at: number | null; close_reason: string | null; initiator_key: string; initiator_fingerprint: string; target_key: string; target_fingerprint: string; initiator_generation: number; target_generation: number; initiator_candidates: string; target_candidates: string; initiator_body_hash: string | null; target_body_hash: string | null; initiator_receipt: number; target_receipt: number; initiator_transport_identity:string|null; target_transport_identity:string|null }
