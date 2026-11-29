// SPDX-License-Identifier: AGPL-3.0-or-later

export type ErrorCode =
  | "INVALID_REQUEST"
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "NOT_FOUND"
  | "VERSION_MISMATCH"
  | "USERNAME_TAKEN"
  | "DEVICE_ALREADY_BOUND"
  | "RATE_LIMITED"
  | "INTERNAL";

export function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export function err(
  status: number,
  code: ErrorCode,
  message: string,
  retryAfter?: number,
): Response {
  const body: { error: { code: ErrorCode; message: string; retry_after?: number } } = {
    error: { code, message },
  };
  if (retryAfter !== undefined) {
    body.error.retry_after = retryAfter;
  }
  return json(body, status);
}
