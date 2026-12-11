import { test } from "node:test";
import assert from "node:assert/strict";
import { createSignetClaudeServer } from "../dist/claude.js";

test("Claude SDK stdio config keeps the bridge arguments separate", () => {
  assert.deepEqual(
    createSignetClaudeServer(
      "/usr/bin/signet-mcp-bridge",
      "/tmp/signet config.json",
    ),
    {
      type: "stdio",
      command: "/usr/bin/signet-mcp-bridge",
      args: ["--config", "/tmp/signet config.json"],
      alwaysLoad: true,
    },
  );
  assert.throws(() => createSignetClaudeServer("", "config"));
});
