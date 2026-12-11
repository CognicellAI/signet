/** Configure the Claude Agent SDK to use Signet's local stdio MCP bridge. */
import type { McpStdioServerConfig } from "@anthropic-ai/claude-agent-sdk";

export function createSignetClaudeServer(
  command: string,
  configPath: string,
): McpStdioServerConfig {
  if (!command || !configPath)
    throw new Error("Bridge command and config path are required");
  return {
    type: "stdio",
    command,
    args: ["--config", configPath],
    alwaysLoad: true,
  };
}
