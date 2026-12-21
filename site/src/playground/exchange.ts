// Fictional, repeatable identifiers for the inspector. No keys or signatures are generated.
import {reviews} from './cedar';
import {grantFor, grantKey} from './simulator';
import type {Action, Scenario} from './scenarios';
import type {Entry, Session} from './simulator';

const base58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function sample(label: string, length = 22, alphabet = base58) {
  let n = 17;
  for (const ch of label) n = (Math.imul(n, 31) + ch.charCodeAt(0)) >>> 0;
  let text = '';
  for (let i = 0; i < length; i++) {
    n = (Math.imul(n, 1664525) + 1013904223) >>> 0;
    text += alphabet[(n >>> 8) % alphabet.length];
  }
  return text;
}
const part = (data: unknown) => ({mediaType: 'application/json', data});
const seconds = (e: Entry) => Math.floor(e.time / 1000);
const utc = (e: Entry) => new Date(e.time).toISOString();

export function exchange(s: Scenario, session: Session, a: Action, entry?: Entry) {
  const wallet_scid = 'Qm' + sample(s.id, 44);
  const wallet_did = 'did:webvh:' + wallet_scid + ':wallet.example';
  const agent_did = 'did:webvh:Qm' + sample(s.id + a.agent, 44) + ':agent.example';
  const caller_kid = agent_did + '#authentication';
  const grant = grantFor(s, a);
  const grant_id = grant && 'grt_' + sample(s.id + grantKey(grant));
  const id = entry?.requestId ?? 'preview';
  const seed = s.id + ':' + id;
  const task_id = 'tsk_' + sample('task' + seed);
  const contextId = 'ctx_' + sample('context' + seed);
  const history = entry ? session.log.filter((e) => e.requestId === id && e.seq <= entry.seq) : [];
  const sent = entry?.review ? history[0] : entry;
  const payload = {wallet_did, request_id: id, action: 'invoke', op: a.op, args: a.args, grant_id};
  const nonce = (e: Entry) => sample('nonce' + seed + ':' + e.seq);
  const times = sent ? ';created=' + seconds(sent) + ';expires=' + (seconds(sent) + 120) : '';
  const request = {
    headers: {
      'a2a-target-did': wallet_did,
      'content-digest': 'sha-256=:<simulated>:',
      'signature-input':
        'sig1=("content-digest" "a2a-target-did");alg="ed25519"' +
        times +
        ';keyid="' +
        caller_kid +
        '";nonce="' +
        (sent ? nonce(sent) : 'preview') +
        '";tag="request-integrity"',
      signature: 'sig1=:<simulated>:',
    },
    body: {
      jsonrpc: '2.0',
      id,
      method: 'SendMessage',
      params: {message: {messageId: id, role: 'ROLE_USER', parts: [part(payload)]}},
    },
  };
  function response(e: Entry) {
    if (e.status === 'Denied' && !e.review)
      return {status: 403, body: {jsonrpc: '2.0', id, error: {code: -32001, message: 'policy_denied'}}};
    const pending = e.status === 'Pending';
    const state = pending
      ? 'TASK_STATE_AUTH_REQUIRED'
      : e.status === 'Denied'
        ? 'TASK_STATE_REJECTED'
        : 'TASK_STATE_COMPLETED';
    const original = e.cached ? session.log[e.cached - 1] : e;
    const output = original.mock?.output;
    if (e.review)
      return {
        status: 200,
        body: {
          id: task_id,
          context_id: contextId,
          iss: agent_did,
          request_id: id,
          wallet_scid,
          state,
          action: 'invoke',
          op: a.op,
          payload,
          grant_id,
          error: e.reason === 'grant_revoked' ? e.reason : undefined,
          artifact: output,
          created_at: seconds(history[0]),
          updated_at: seconds(e),
        },
      };
    const message = pending
      ? {
          messageId: 'msg-auth-' + task_id,
          role: 'ROLE_AGENT',
          parts: [{text: 'Owner authorization required in Signet wallet'}],
        }
      : undefined;
    const task = {
      id: task_id,
      contextId,
      status: {state, timestamp: utc(original), message},
      metadata: {grant_id},
      artifacts: output ? [{artifactId: 'art-' + task_id, parts: [part(output)]}] : undefined,
    };
    return {status: 200, body: {jsonrpc: '2.0', id, result: {task}}};
  }
  function events(e: Entry) {
    const actor = e.review ? 'owner:loopback' : 'agent:' + agent_did;
    const base = {
      occurred_at: seconds(e),
      occurred_utc: utc(e),
      surface: e.review ? 'owner' : 'a2a',
      actor,
      wallet_did,
      wallet_scid,
      agent_did,
      request_id: id,
      op: a.op,
      grant_id,
      trace_id: sample(seed + ':' + e.seq, 32, '0123456789abcdef'),
    };
    const proof = e.review
      ? {}
      : {caller_kid, proof_typ: 'rfc9421', proof_purpose: 'request-integrity', proof_jti: nonce(e)};
    const task = {...base, ...proof, task_id, context_id: contextId};
    if (e.status === 'Cached')
      return [{event_type: 'task.idempotent_replay', outcome: 'ok', decision: 'replay', ...task}];
    if (e.review && e.reason === 'grant_revoked')
      return [{event_type: 'grant.revoked', outcome: 'ok', ...base, grant_version: 2}];
    if (e.reason === 'owner_denied')
      return [{event_type: 'task.denied', outcome: 'denied', decision: 'deny', ...task}];
    const decision = e.status === 'Pending' ? 'step_up' : e.status === 'Denied' ? 'deny' : 'allow';
    const policy_id =
      e.reason === 'incident_active'
        ? 'incident-kill-switch'
        : decision === 'step_up'
          ? reviews[grant?.review ?? 'amount_needs_review'][0]
          : 'grant';
    const decision_id = sample('decision' + seed + ':' + e.seq, 64, '0123456789abcdef');
    const evaluation = {
      event_type: 'pdp.evaluated',
      outcome: decision,
      decision,
      reason_code: e.reason,
      ...base,
      pdp_engine: 'cedar',
      policy_id,
      policy_revision: '1',
      decision_id,
      authorization: {
        decision_id,
        verdict: decision,
        reason_code: e.reason,
        selected_grant_id: grant_id,
        firing_policy_ids: policy_id === 'grant' ? [] : [policy_id],
        step_up_policy_ids: decision === 'step_up' ? [policy_id] : [],
        evidence: {
          used_calls: e.usage.calls - (e.mock ? 1 : 0),
          limit_calls: grant && Math.min(grant.limit, e.settings.limit),
          ...(grant?.provider === 'Stripe' && {
            cost: a.args.amount_cents,
            unit: 'USD_MINOR',
            budget_spent: e.usage.spent - (e.mock ? Number(a.args.amount_cents) : 0),
            budget_max: e.settings.budget,
          }),
        },
      },
    };
    if (e.status === 'Denied')
      return [
        evaluation,
        {
          event_type: e.review ? 'task.denied' : 'a2a.policy_denied',
          outcome: 'denied',
          decision,
          ...base,
          ...proof,
          task_id: e.review ? task_id : undefined,
        },
      ];
    if (e.status === 'Pending')
      return [
        evaluation,
        {event_type: 'task.auth_required', outcome: 'pending', decision: 'require_approval', ...task},
      ];
    return [
      evaluation,
      ...(e.review ? [{event_type: 'task.approved', outcome: 'ok', decision, ...task}] : []),
      {
        event_type: 'task.completed',
        outcome: 'ok',
        decision,
        ...task,
        provider: grant?.provider.toLowerCase(),
        enforcement_boundary: 'wallet_executed',
        credential_handle: 'demo-' + grant?.provider.toLowerCase(),
        provider_status: 200,
      },
    ];
  }
  if (a.kind === 'incident')
    return {
      request: undefined,
      response: entry
        ? {status: 200, body: {wallet_did, wallet_scid, authorization: {wallet_labels: {incident: 'active'}}}}
        : undefined,
      events: [],
    };
  if (a.kind === 'draft' || entry?.reason === 'no_receipt')
    return {request: undefined, response: undefined, events: []};
  return {
    request,
    response: entry ? response(entry) : undefined,
    events: history.flatMap((e) =>
      events(e).map((record, index) => ({
        seq: (e.seq - 1) * 3 + index + 1,
        ...record,
        span_id: sample('span' + seed + ':' + e.seq + ':' + index, 16, '0123456789abcdef'),
      })),
    ),
  };
}
