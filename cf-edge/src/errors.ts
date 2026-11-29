// SPDX-License-Identifier: AGPL-3.0-only
export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public retry?: number) { super(message); }
}
export function fail(status: number, code: string, message = "请求无法完成。", retry?: number): never { throw new ApiError(status, code, message, retry); }
export function json(value: unknown, status = 200) { return Response.json(value, { status }); }
