// SPDX-License-Identifier: AGPL-3.0-only
import { cloudflareTest,readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";
export default defineConfig({
  plugins:[cloudflareTest(async()=>({wrangler:{configPath:"./wrangler.jsonc",environment:"control2"},
    miniflare:{d1Databases:["DB","GRANT_MIGRATION_DB","LEASE_MIGRATION_DB"],bindings:{TEST_MIGRATIONS:await readD1Migrations("./migrations"),PUBLIC_ORIGIN:"https://onexus.test",REGISTRATION_MODE:"open"}}}))],
  test:{include:["test/**/*.spec.ts"],setupFiles:["./test/setup.ts"],testTimeout:120000,hookTimeout:120000,
    reporters:["default","junit"],outputFile:{junit:"test-results/runtime.xml"}}
});
