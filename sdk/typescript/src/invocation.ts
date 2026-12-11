export type InvocationOptions = {
  grantId?: string;
  jitGrant?: Record<string, unknown>;
};

/**
 * Resolve a tool call to a durable business request ID and fixed invocation
 * options. Store this mapping in the host session; reuse it on retries.
 */
export type InvocationFor = (call: {
  operation: string;
  toolCallId: string;
}) => Promise<{
  requestId: string;
  options?: InvocationOptions;
}>;
