/** Optional OpenAI Agents SDK adapter. */
import { tool } from "@openai/agents";
import { Ajv2020 } from "ajv/dist/2020.js";
import type { SignetClient } from "./index.js";
import type { InvocationFor } from "./invocation.js";

export async function createSignetAgentTools(
  client: SignetClient,
  history: string,
  invocationFor: InvocationFor,
) {
  const entries = await client.discover(history);
  const names = new Set<string>();
  return entries.map((entry) => {
    const op: string = entry.op;
    const name = `wallet_${op.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
    if (name.length > 64 || names.has(name))
      throw new Error("Operation tool name is too long or collides");
    names.add(name);
    return tool({
      name,
      description: entry.description,
      parameters: entry.input_schema,
      strict: false,
      errorFunction: null,
      execute: async (args, _context, details) => {
        const id = details?.toolCall?.callId;
        if (!id) throw new Error("A stable tool call ID is required");
        const current = (await client.discover(history)).find(
          (item) => item.op === op,
        );
        if (!current) throw new Error("Operation no longer available");
        const validate = new Ajv2020({ strict: false }).compile(
          current.input_schema,
        );
        if (!validate(args)) throw new Error("Invalid operation arguments");
        const invocation = await invocationFor({
          operation: op,
          toolCallId: id,
        });
        if (!invocation.requestId)
          throw new Error("A stable business request ID is required");
        return JSON.stringify(
          await client.invoke(
            op,
            args as Record<string, unknown>,
            invocation.requestId,
            invocation.options,
          ),
        );
      },
    });
  });
}
