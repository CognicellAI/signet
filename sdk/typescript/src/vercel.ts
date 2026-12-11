/** Optional Vercel AI SDK 5 adapter for a verified Signet wallet. */
import { tool, jsonSchema, type JSONSchema7 } from "ai";
import { Ajv2020 } from "ajv/dist/2020.js";
import type { SignetClient } from "./index.js";

type Arguments = Record<string, unknown>;
import type { InvocationFor } from "./invocation.js";
export type { InvocationFor } from "./invocation.js";

export async function createSignetTools(
  client: SignetClient,
  history: string,
  invocationFor: InvocationFor,
) {
  const catalog = await client.discover(history);
  const result: Record<
    string,
    ReturnType<typeof tool<Arguments, Record<string, unknown>>>
  > = {};
  for (const entry of catalog) {
    const op: string = entry.op;
    const name = `wallet_${op.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
    if (name.length > 64 || Object.hasOwn(result, name))
      throw new Error("Operation tool name is too long or collides");
    const validate = new Ajv2020({ strict: false }).compile<Arguments>(
      entry.input_schema,
    );
    const inputSchema = jsonSchema<Arguments>(
      entry.input_schema as JSONSchema7,
      {
        validate: (value) =>
          validate(value)
            ? { success: true, value }
            : {
                success: false,
                error: new Error("Invalid operation arguments"),
              },
      },
    );
    result[name] = tool({
      description: entry.description,
      inputSchema,
      execute: async (args, options) => {
        // The wallet catalog may change while tools are registered. Reverify
        // and validate against the current schema before every transmission.
        const current = (await client.discover(history)).find(
          (item) => item.op === op,
        );
        if (!current) throw new Error("Operation no longer available");
        const currentValidate = new Ajv2020({ strict: false }).compile(
          current.input_schema,
        );
        if (!currentValidate(args))
          throw new Error("Invalid operation arguments");
        const invocation = await invocationFor({
          operation: op,
          toolCallId: options.toolCallId,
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
  }
  return result;
}
