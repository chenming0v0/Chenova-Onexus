// SPDX-License-Identifier: AGPL-3.0-only
// 从 openapi.yaml 生成；用 verify_openapi.py --sync 更新。
export const operations = {
  "get_health": {
    "method": "GET",
    "path": "/v0/health"
  },
  "get_capabilities": {
    "method": "GET",
    "path": "/v0/capabilities"
  },
  "register_account": {
    "method": "POST",
    "path": "/v0/auth/register"
  },
  "login": {
    "method": "POST",
    "path": "/v0/auth/login"
  },
  "refresh_account_session": {
    "method": "POST",
    "path": "/v0/auth/refresh"
  },
  "revoke_account_refresh": {
    "method": "POST",
    "path": "/v0/auth/revoke"
  },
  "create_qr_login": {
    "method": "POST",
    "path": "/v0/auth/qr_login"
  },
  "preview_qr_login": {
    "method": "GET",
    "path": "/v0/auth/qr_login/{request_id}"
  },
  "approve_qr_login": {
    "method": "POST",
    "path": "/v0/auth/qr_login/{request_id}/approve"
  },
  "poll_qr_login": {
    "method": "POST",
    "path": "/v0/auth/qr_login/{request_id}/poll"
  },
  "cancel_qr_login": {
    "method": "POST",
    "path": "/v0/auth/qr_login/{request_id}/cancel"
  },
  "logout": {
    "method": "POST",
    "path": "/v0/auth/logout"
  },
  "get_account": {
    "method": "GET",
    "path": "/v0/account"
  },
  "create_device_challenge": {
    "method": "POST",
    "path": "/v0/device_challenges"
  },
  "register_device": {
    "method": "POST",
    "path": "/v0/devices"
  },
  "list_devices": {
    "method": "GET",
    "path": "/v0/devices"
  },
  "get_device": {
    "method": "GET",
    "path": "/v0/devices/{device_id}"
  },
  "update_device": {
    "method": "PATCH",
    "path": "/v0/devices/{device_id}"
  },
  "revoke_device": {
    "method": "DELETE",
    "path": "/v0/devices/{device_id}"
  },
  "renew_device_lease": {
    "method": "PUT",
    "path": "/v0/devices/{device_id}/lease"
  },
  "issue_assist_code": {
    "method": "POST",
    "path": "/v0/devices/{device_id}/assist_code"
  },
  "poll_mailbox": {
    "method": "GET",
    "path": "/v0/mailbox"
  },
  "create_session": {
    "method": "POST",
    "path": "/v0/sessions"
  },
  "list_sessions": {
    "method": "GET",
    "path": "/v0/sessions"
  },
  "get_session": {
    "method": "GET",
    "path": "/v0/sessions/{session_id}"
  },
  "accept_session": {
    "method": "POST",
    "path": "/v0/sessions/{session_id}/accept"
  },
  "reject_session": {
    "method": "POST",
    "path": "/v0/sessions/{session_id}/reject"
  },
  "publish_candidates": {
    "method": "PUT",
    "path": "/v0/sessions/{session_id}/candidates"
  },
  "issue_punch_grant": {
    "method": "POST",
    "path": "/v0/sessions/{session_id}/punch_grants"
  },
  "close_session": {
    "method": "POST",
    "path": "/v0/sessions/{session_id}/close"
  },
  "renew_session_lease": {
    "method": "PUT",
    "path": "/v0/sessions/{session_id}/lease"
  },
  "revoke_session_lease": {
    "method": "DELETE",
    "path": "/v0/sessions/{session_id}/lease"
  },
  "sponsor_route": {
    "method": "POST",
    "path": "/v0/sponsored_routes"
  },
  "renew_sponsored_route": {
    "method": "PUT",
    "path": "/v0/sponsored_routes/{route_id}"
  },
  "close_sponsored_route": {
    "method": "DELETE",
    "path": "/v0/sponsored_routes/{route_id}"
  },
  "get_route_challenge": {
    "method": "POST",
    "path": "/v0/sponsored_routes/{route_id}/challenge"
  },
  "redeem_route_credentials": {
    "method": "POST",
    "path": "/v0/sponsored_routes/{route_id}/credentials"
  },
  "publish_route": {
    "method": "PUT",
    "path": "/v0/sessions/{session_id}/route"
  },
  "fallback_route": {
    "method": "POST",
    "path": "/v0/sessions/{session_id}/fallback"
  },
  "get_relay_config": {
    "method": "GET",
    "path": "/v0/relay/config"
  },
  "get_relay_registry": {
    "method": "GET",
    "path": "/v0/relay/registry"
  },
  "get_relay_credentials": {
    "method": "PUT",
    "path": "/v0/sessions/{session_id}/relay"
  },
  "revoke_relay_credentials": {
    "method": "DELETE",
    "path": "/v0/sessions/{session_id}/relay"
  }
};
