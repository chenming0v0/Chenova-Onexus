// SPDX-License-Identifier: AGPL-3.0-only
import { it } from "vitest";
import { sharedScenario } from "../scripts/shared-scenario.mjs";
import { api } from "./helpers";
it("执行 CF 与 Rust 共用的 HTTP 验收场景",async()=>{
  await sharedScenario(api);
});
