// SPDX-License-Identifier: AGPL-3.0-or-later
// 滑动窗口限频：模块级 Map，每 isolate 独立（公益场景软限制可接受）

const windows = new Map<string, number[]>();
const WINDOW_MS = 60_000;
const MAX_KEYS = 10_000;

export interface RateLimitResult {
  allowed: boolean;
  retryAfter: number;
}

export function checkRate(key: string, limitPerMinute: number): RateLimitResult {
  const now = Date.now();
  const recent = (windows.get(key) ?? []).filter((ts) => now - ts < WINDOW_MS);
  if (recent.length >= limitPerMinute) {
    const oldest = recent[0] ?? now;
    return { allowed: false, retryAfter: Math.max(1, Math.ceil((WINDOW_MS - (now - oldest)) / 1000)) };
  }
  recent.push(now);
  windows.set(key, recent);
  if (windows.size > MAX_KEYS) {
    for (const [mapKey, stamps] of windows) {
      if (stamps.every((ts) => now - ts >= WINDOW_MS)) windows.delete(mapKey);
      if (windows.size <= MAX_KEYS / 2) break;
    }
  }
  return { allowed: true, retryAfter: 0 };
}
