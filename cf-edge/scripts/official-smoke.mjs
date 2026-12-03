// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import contract from "../src/contract.json" with { type: "json" };

const require = createRequire(import.meta.url);
const Ajv2020 = require("ajv/dist/2020").default;
const addFormats = require("ajv-formats").default;
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
ajv.addFormat("password", true);
ajv.addFormat("int64", true);
const contractRoot = "https://onexus.test/contract";
ajv.addSchema({ $id: contractRoot, components: contract.components });
const validateResponse = (name) => ajv.compile({ $ref: `${contractRoot}#/components/schemas/${name}` });
const responseValidators = new Map();
const origin = new URL(process.env.ONEXUS_BASE_URL || "");
assert.equal(origin.href, "https://p2p.chenl.ing/");
const contractBytes = readFileSync(new URL("../../openapi.yaml", import.meta.url));
const utf8 = (value) => new TextEncoder().encode(value);
const bytesToHex = (value) => Buffer.from(value).toString("hex");
const bytesToBase64Url = (value) => Buffer.from(value).toString("base64url");
const randomId = () => bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
const concatenate = (...parts) => {
  const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
};

async function call(method, path, token, data, idempotencyKey, expectedStatus) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (data !== undefined) headers["Content-Type"] = "application/json";
  if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
  const response = await fetch(new URL(path, origin), {
    method,
    headers,
    body: data === undefined ? undefined : JSON.stringify(data),
    redirect: "error",
    signal: AbortSignal.timeout(30000),
  });
  let value;
  if (response.status !== 204) {
    try {
      value = await response.json();
    } catch {
      value = undefined;
    }
  }
  assert.equal(response.headers.get("Cache-Control"), "no-store", `${method} ${path} cache policy`);
  assert.equal(response.status, expectedStatus,
    `${method} ${path}: HTTP ${response.status}; code=${value?.error?.code || "non-JSON response"}; cf-ray=${response.headers.get("cf-ray") || "unavailable"}`);
  const template = Object.keys(contract.paths).find((candidate) =>
    new RegExp(`^${candidate.replace(/\{[^}]+\}/g, "[^/]+")}$`).test(path.split("?")[0]));
  assert.ok(template, `HTTP contract has no path for ${method} ${path}`);
  const operation = contract.paths[template][method.toLowerCase()];
  assert.ok(operation, `HTTP contract has no ${method} operation for ${template}`);
  const responseRef = (operation.responses[response.status] || operation.responses.default).$ref;
  const responseName = responseRef.split("/").at(-1);
  const schema = contract.components.responses[responseName].content?.["application/json"].schema;
  if (schema) {
    const schemaName = schema.$ref.split("/").at(-1);
    if (!responseValidators.has(schemaName)) responseValidators.set(schemaName, validateResponse(schemaName));
    const validator = responseValidators.get(schemaName);
    assert.ok(validator(value), `${method} ${template} ${response.status}: response violates ${schemaName} (${JSON.stringify(validator.errors)})`);
  } else {
    assert.equal(value, undefined, `${method} ${template} ${response.status} must not return a body`);
  }
  return value;
}

async function registerDevice(accountToken, accountId, displayName) {
  const keys = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey));
  const deviceId = bytesToHex(await crypto.subtle.digest(
    "SHA-256", concatenate(utf8("ornova/device/v0\0"), publicKey)));
  const identityKey = { algorithm: "Ed25519", public_key: bytesToBase64Url(publicKey) };
  const challenge = await call("POST", "/v0/device_challenges", accountToken,
    { device_id: deviceId, identity_key: identityKey }, undefined, 201);
  assert.equal(challenge.account_subject, accountId);
  assert.equal(challenge.device_id, deviceId);
  assert.equal(challenge.identity_key.public_key, identityKey.public_key);
  assert.equal(challenge.normalized_https_origin, origin.origin);
  const signingInput = new Uint8Array(Buffer.from(challenge.signing_input, "base64url"));
  const proof = bytesToBase64Url(new Uint8Array(await crypto.subtle.sign("Ed25519", keys.privateKey, signingInput)));
  const registration = await call("POST", "/v0/devices", accountToken, {
    challenge_id: challenge.challenge_id,
    device_id: deviceId,
    identity_key: identityKey,
    proof,
    display_name: displayName,
    platform: "windows",
  }, undefined, 201);
  return { id: deviceId, code: registration.device.device_code, pairing_password: registration.pairing_password, token: registration.device_token };
}

async function bestEffort(method, path, token, data, idempotencyKey) {
  try {
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    if (data !== undefined) headers["Content-Type"] = "application/json";
    if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
    const response = await fetch(new URL(path, origin), {
      method,
      headers,
      body: data === undefined ? undefined : JSON.stringify(data),
      redirect: "error",
      signal: AbortSignal.timeout(10000),
    });
    if (![200, 204].includes(response.status)) console.error(`cleanup failed: ${method} ${path.split("/").slice(-1)[0]} HTTP ${response.status}`);
  } catch {
    console.error(`cleanup failed: ${method} request did not complete`);
  }
}

const accountState = { token: undefined, devices: [], sessionId: undefined, closeKey: undefined };
try {
  const health = await call("GET", "/v0/health", undefined, undefined, undefined, 200);
  assert.equal(health.status, "ok");
  const capabilities = await call("GET", "/v0/capabilities", undefined, undefined, undefined, 200);
  assert.equal(capabilities.registration_mode, "open");
  assert.equal(capabilities.deployment_mode, "public");
  assert.equal(capabilities.features.punch, false, "official control plane punch capability must remain disabled");
  assert.equal(capabilities.features.relay, false, "official control plane relay capability must remain disabled");
  const publicContract = await fetch(new URL("/openapi.yaml", origin), {
    redirect: "error", signal: AbortSignal.timeout(15000),
  });
  assert.equal(publicContract.status, 200, "public OpenAPI status");
  assert.match(publicContract.headers.get("content-type") || "", /application\/yaml/i, "public OpenAPI MIME");
  const publicContractBytes = Buffer.from(await publicContract.arrayBuffer());
  assert.equal(Buffer.compare(publicContractBytes, contractBytes), 0,
    "public OpenAPI must exactly match the checked-out contract");
  const publicContractSha256 = bytesToHex(await crypto.subtle.digest("SHA-256", publicContractBytes));
  console.log(`官方公开契约 SHA-256: ${publicContractSha256}；punch=false；relay=false。`);

  // 凭据只在本次 GitHub-hosted 进程内生成和使用，不写入输出或制品。
  const username = `official_smoke_${randomId().slice(0, 17)}`;
  const password = `Strong-${randomId()}-${randomId()}`;
  const account = await call("POST", "/v0/auth/register", undefined, { username, password }, undefined, 201);
  const login = await call("POST", "/v0/auth/login", undefined, { username, password }, undefined, 200);
  assert.equal(login.account.account_id, account.account_id);
  accountState.token = login.access_token;

  const source = await registerDevice(accountState.token, account.account_id, "GitHub hosted smoke A");
  accountState.devices.push(source);
  const target = await registerDevice(accountState.token, account.account_id, "GitHub hosted smoke B");
  accountState.devices.push(target);
  await call("PUT", `/v0/devices/${target.id}/lease`, target.token,
    { accepting_sessions: true, listen_window_seconds: 120 }, undefined, 200);
  accountState.closeKey = randomId();
  const pending = await call("POST", "/v0/sessions", source.token, {
    target_device_code: target.code,
    pairing_password: target.pairing_password,
    wire_version: "ornova/0.2",
    requested_grant: "diagnostic_echo",
  }, randomId(), 201);
  accountState.sessionId = pending.session_id;
  assert.equal(pending.state, "accepted");
  const accepted = await call("POST", `/v0/sessions/${pending.session_id}/accept`, target.token,
    { expected_revision: 1 }, randomId(), 200);
  assert.equal(accepted.state, "accepted");
  assert.ok(accepted.admission);
  const closed = await call("POST", `/v0/sessions/${pending.session_id}/close`, source.token,
    { reason: "coordination_complete" }, accountState.closeKey, 200);
  assert.equal(closed.state, "closed");
} finally {
  if (accountState.sessionId && accountState.devices[0]) {
    await bestEffort("POST", `/v0/sessions/${accountState.sessionId}/close`, accountState.devices[0].token,
      { reason: "coordination_complete" }, accountState.closeKey);
  }
  if (accountState.token) {
    for (const device of accountState.devices) {
      await bestEffort("DELETE", `/v0/devices/${device.id}`, accountState.token);
    }
    await bestEffort("POST", "/v0/auth/logout", accountState.token);
  }
}

console.log("官方 Cloudflare smoke 通过：health、capabilities、OpenAPI 字节匹配、账号注册/登录、双设备签名注册、会话批准/关闭。凭据未输出。");
