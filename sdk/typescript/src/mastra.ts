/** Optional Mastra 1.x adapter. */
import { createTool } from "@mastra/core/tools";
import { Ajv2020 } from "ajv/dist/2020.js";
import type { SignetClient } from "./index.js";
import type { InvocationFor } from "./invocation.js";

export async function createSignetMastraTools(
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
    const validate = new Ajv2020({ strict: false }).compile<
      Record<string, unknown>
    >(entry.input_schema);
    const schema = {
      "~standard": {
        version: 1 as const,
        vendor: "signet",
        validate: (value: unknown) =>
          validate(value)
            ? { value }
            : { issues: [{ message: "Invalid operation arguments" }] },
        jsonSchema: {
          input: () => entry.input_schema,
          output: () => entry.input_schema,
        },
      },
    };
    return createTool({
      id: name,
      description: entry.description,
      inputSchema: schema,
      execute: async (args, context) => {
        const id = context.agent?.toolCallId;
        if (!id) throw new Error("A stable tool call ID is required");
        if (!args) throw new Error("Invalid operation arguments");
        const current = (await client.discover(history)).find(
          (item) => item.op === op,
        );
        if (!current) throw new Error("Operation no longer available");
        if (!new Ajv2020({ strict: false }).compile(current.input_schema)(args))
          throw new Error("Invalid operation arguments");
        const invocation = await invocationFor({
          operation: op,
          toolCallId: id,
        });
        if (!invocation.requestId)
          throw new Error("A stable business request ID is required");
        return client.invoke(
          op,
          args,
          invocation.requestId,
          invocation.options,
        );
      },
    });
  });
}
