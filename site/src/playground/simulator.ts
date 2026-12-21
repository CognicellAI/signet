// A deterministic teaching model. No credentials, cryptography, network calls or Cedar interpreter.
import {comment, post, refund, send} from './scenarios';
import type {Args, Action, Grant, Scenario} from './scenarios';

export const usd = (cents: number) =>
  '$' + (cents / 100).toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2});
export type Settings = {
  budget: number;
  threshold: number;
  limit: number;
  incident: boolean;
  reviewWrites: boolean;
  revoked: string[];
};
export type Usage = {calls: number; spent: number};
type Status = 'Allowed' | 'Approved' | 'Denied' | 'Pending' | 'Cached' | 'Updated' | 'Drafted';
type Mock = {raw: Record<string, unknown>; output: Record<string, unknown>};
export type Entry = {
  seq: number;
  time: number;
  requestId: string;
  step: number;
  action: Action;
  status: Status;
  reason: string;
  detail: string;
  settings: Settings;
  usage: Usage;
  mock?: Mock;
  cached?: number;
  review?: boolean;
};
export type Session = {
  settings: Settings;
  usage: Record<string, Usage>;
  log: Entry[];
  pending?: Entry;
  draft?: Args;
};
export function fresh(): Session {
  return {
    settings: {budget: 10000, threshold: 3000, limit: 5, incident: false, reviewWrites: true, revoked: []},
    usage: {},
    log: [],
  };
}
export const grantKey = (g: Grant) => g.agent + ':' + g.op;
export const usageFor = (session: Session, g: Grant): Usage =>
  session.usage[grantKey(g)] ?? {calls: 0, spent: 0};
export function amount(value: string): number {
  return /^\d{1,7}(\.\d{1,2})?$/.test(value) ? Math.round(Number(value) * 100) : 0;
}
export function invalid(a: Action) {
  if (a.kind === 'incident' || a.kind === 'retry') return false;
  return Object.values(a.args).some((v) =>
    typeof v === 'string' ? !v.trim() : !Number.isSafeInteger(v) || v <= 0,
  );
}
export function grantFor(s: Scenario, a: Action) {
  return s.grants.find((g) => g.agent === a.agent && g.op === a.op);
}
export function grantFailure(g: Grant, args: Args, usage: Usage, settings: Settings) {
  if (settings.revoked.includes(grantKey(g))) return 'grant_revoked';
  if (usage.calls >= Math.min(settings.limit, g.limit)) return 'grant_calls_exhausted';
  if (g.op === refund && usage.spent + Number(args.amount_cents) > settings.budget)
    return 'grant_budget_exceeded';
  if (Object.entries(g.scope).some(([key, v]) => args[key] !== v)) return 'grant_scope_mismatch';
  return '';
}
const explanations: Record<string, string> = {
  grant_revoked: 'The owner revoked this grant. The agent needs a new grant to continue.',
  grant_calls_exhausted: 'The agent has used every call on this grant.',
  grant_budget_exceeded: 'The refund would put the agent over budget.',
  incident_active: 'The incident switch blocked this request. Turn it off in Policies before trying again.',
  no_matching_grant: 'The owner hasn’t given this agent permission to do that.',
  amount_needs_review: 'The refund exceeds the review threshold. The budget stays the same until approval.',
  write_needs_approval: 'Check the destination and the message before posting.',
  merge_review: 'Jordan needs to approve merging pull request 42 into main.',
  email_review:
    'Morgan needs to review the recipient, subject and message before the assistant can send this email.',
  owner_denied: 'The owner declined the request. The agent still has the same number of calls left.',
  invalid_arguments:
    'Supply non-empty fields and positive whole numbers. Refunds must be positive with at most two decimal places.',
  no_receipt: 'The last request has no receipt. Complete a refund before retrying.',
};
function mock(a: Action, id: string): Mock {
  const args = a.args;
  let output: Record<string, unknown>;
  switch (a.op) {
    case refund:
      output = {
        refund_id: 're_demo',
        charge: args.charge,
        amount_cents: args.amount_cents,
        currency: 'usd',
        status: 'succeeded',
      };
      return {
        raw: {id: output.refund_id, status: output.status, customer_email: 'decoy@example.invalid'},
        output,
      };
    case comment:
      return {
        raw: {id: 42, body: args.body, user: {email: 'decoy@example.invalid'}},
        output: {comment_id: 42},
      };
    case post:
      output = {channel: args.channel, ts: '1730000000.000001'};
      return {
        raw: {ok: true, ...output, message: {text: args.text, private_note: 'internal demo note'}},
        output,
      };
    case 'linear.issue.read.v3':
      output = {id: args.id, title: 'Review session expiry', url: 'https://example.invalid/SEC-42'};
      break;
    case 'gitea.branch.read':
      output = {branch: args.branch, revision: 'demo-42'};
      break;
    case 'gitea.file.update':
      output = {path: args.path, branch: args.branch, updated: true};
      break;
    case 'gitea.pull.merge':
      output = {merged: true, pull: args.pull};
      break;
    case 'gitea.ci.read':
      output = {run: args.run, tests: 'passed'};
      break;
    case 'twilio.sms.send':
      output = {id, status: 'queued'};
      break;
    case 'calendar.events.list':
      output = {event: 'Pilot review', time: '10:00'};
      break;
    case 'salesforce.contact.read':
      output = {name: 'Sam', email: 'sam@example.com'};
      break;
    case 'slack.conversations.history.v1':
      output = {messages: [{ts: '1730000000.000001', text: 'Ask Sam about Thursday.'}]};
      break;
    case send:
      output = {id, status: 'sent'};
      break;
    default:
      throw new Error('No mock for ' + a.op);
  }
  return {raw: {...output, internal_note: 'Private demo field'}, output};
}
// Revocation closes an outstanding task in the same transition as the grant.
// Keep its original request and usage snapshot in the audit trail.
export function revoke(session: Session, grant: Grant): Session {
  const {pending, settings, log} = session;
  const key = grantKey(grant);
  if (settings.revoked.includes(key)) return session;
  const next = {...settings, revoked: [...settings.revoked, key]};
  if (!pending || pending.action.agent !== grant.agent || pending.action.op !== grant.op)
    return {...session, settings: next};
  const rejection: Entry = {
    ...pending,
    seq: log.length + 1,
    time: Date.now(),
    settings: next,
    review: true,
    status: 'Denied',
    reason: 'grant_revoked',
    detail:
      'The owner revoked the grant while this request was waiting for approval. No provider call was made.',
  };
  return {...session, settings: next, pending: undefined, log: [...log, rejection]};
}

export function execute(
  s: Scenario,
  session: Session,
  step: number,
  action: Action,
  choice?: 'approve' | 'deny',
): Session {
  // A review always consumes the stored snapshot, never replacement arguments.
  const pending = session.pending;
  if (!!choice !== !!pending) return session;
  const a = pending?.action ?? {...action, args: {...action.args}};
  const {settings, log} = session;
  const seq = log.length + 1;
  const g = grantFor(s, a);
  const usage = g ? usageFor(session, g) : {calls: 0, spent: 0};
  const base = {
    seq,
    time: Date.now(),
    requestId: pending?.requestId ?? s.id + '-' + seq,
    step: pending?.step ?? step,
    action: a,
    settings,
    usage,
    review: !!pending,
  };
  function finish(
    status: Status,
    reason: string,
    detail = explanations[reason],
    extra: Partial<Entry> = {},
  ): Session {
    const entry = {...base, status, reason, detail, ...extra};
    return {
      ...session,
      settings: entry.settings,
      log: [...log, entry],
      pending: status === 'Pending' ? entry : undefined,
    };
  }
  if (a.kind === 'incident')
    return finish(
      'Updated',
      'incident_active',
      'Maya paused refunds. Turn off the incident switch in Policies to resume them.',
      {settings: {...settings, incident: true}},
    );
  if (a.kind === 'retry') {
    const last = log
      .slice()
      .reverse()
      .find((e) => e.action.op === refund && !e.action.kind);
    if (!last?.mock) return finish('Denied', 'no_receipt');
    return finish(
      'Cached',
      'idempotent_replay',
      'The wallet returned the original receipt and left the budget unchanged.',
      {requestId: last.requestId, cached: last.seq, action: {...a, args: last.action.args}},
    );
  }
  if (invalid(a)) return finish('Denied', 'invalid_arguments');
  if (a.kind === 'draft')
    return {
      ...finish(
        'Drafted',
        'agent_local',
        'The assistant saved the draft. Morgan can review it in the next step.',
      ),
      draft: a.args,
    };
  if (!g) return finish('Denied', 'no_matching_grant');
  const failure = grantFailure(g, a.args, usage, settings);
  if (choice === 'deny') return finish('Denied', 'owner_denied');
  if (failure)
    return finish('Denied', failure, failure === 'grant_scope_mismatch' ? g.boundary : explanations[failure]);
  if (g.write && settings.incident) return finish('Denied', 'incident_active');
  const cost = a.op === refund ? Number(a.args.amount_cents) : 0;
  const review = cost > settings.threshold ? 'amount_needs_review' : g.review;
  if (!choice && review && (review !== 'write_needs_approval' || settings.reviewWrites))
    return finish('Pending', review);
  const after = {calls: usage.calls + 1, spent: usage.spent + cost};
  const detail = cost
    ? `${g.result} Maya’s remaining budget is ${usd(settings.budget - after.spent)}.`
    : g.result;
  const result = finish(choice ? 'Approved' : 'Allowed', 'allow', detail, {
    usage: after,
    mock: mock(a, base.requestId),
  });
  return {...result, usage: {...session.usage, [grantKey(g)]: after}};
}
