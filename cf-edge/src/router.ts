// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Env } from "./types";
import { err, json } from "./errors";
import {
  handleAddress,
  handleCandidates,
  handleRegister,
  handleSession,
} from "./signaling";
import {
  handleAccountBindDevice,
  handleAccountLogin,
  handleAccountRegister,
} from "./accounts";

export async function route(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  try {
    if (req.method === "GET" && url.pathname === "/healthz") {
      return json({ status: "ok", version: "0.1.0-m1" });
    }
    if (req.method === "POST" && url.pathname === "/v0/register") return handleRegister(req, env);
    if (req.method === "POST" && url.pathname === "/v0/address") return handleAddress(req, env);
    if (req.method === "POST" && url.pathname === "/v0/candidates") return handleCandidates(req, env);
    if (req.method === "POST" && url.pathname === "/v0/session") return handleSession(req, env);
    if (req.method === "POST" && url.pathname === "/v1/account/register") return handleAccountRegister(req, env);
    if (req.method === "POST" && url.pathname === "/v1/account/login") return handleAccountLogin(req, env);
    if (req.method === "POST" && url.pathname === "/v1/account/devices") return handleAccountBindDevice(req, env);
    return err(404, "NOT_FOUND", "未知端点");
  } catch (error) {
    console.error("unhandled error", error);
    return err(500, "INTERNAL", "服务器内部错误");
  }
}
