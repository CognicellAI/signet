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
  grant_revoked: 'The owner revoked this grant. The agent can no longer use it.',
  grant_calls_exhausted: 'This grant has no calls left. Other agents and operations keep their own limits.',
  grant_budget_exceeded: 'This refund exceeds the remaining budget. No additional money was spent.',
  grant_scope_mismatch:
    'The requested target is outside this grant. Compare the request with the allowed target below.',
  incident_active: 'The incident switch blocks new writes, including requests the owner previously reviewed.',
  no_matching_grant:
    'This agent has no grant for that operation. Another agent’s permissions do not transfer.',
  amount_needs_review: 'This amount exceeds the review threshold. It has not been charged to the budget.',
  write_needs_approval: 'The destination is allowed. Review the exact message before releasing this write.',
  merge_review:
    'The coding agent can propose this merge. The owner must approve the target and pull request.',
  email_review:
    'The assistant needs permission for this exact recipient, subject and body. Approval covers one send.',
  owner_denied: 'The owner declined this request. No provider call or grant usage occurred.',
  invalid_arguments:
    'Supply non-empty fields and positive whole numbers. Refunds must be positive with at most two decimal places.',
  no_receipt: 'No successful refund is available for this retry. There was no new provider call.',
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
      'New writes are blocked until you clear the incident switch in Policies.',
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
      'The wallet returned the original receipt. No second refund was issued.',
      {requestId: last.requestId, cached: last.seq, action: {...a, args: last.action.args}},
    );
  }
  if (invalid(a)) return finish('Denied', 'invalid_arguments');
  if (a.kind === 'draft')
    return {
      ...finish(
        'Drafted',
        'agent_local',
        'The draft stays with the assistant. Sending it is a separate request.',
      ),
      draft: a.args,
    };
  if (!g) return finish('Denied', 'no_matching_grant');
  const failure = grantFailure(g, a.args, usage, settings);
  if (choice === 'deny') return finish('Denied', 'owner_denied');
  if (failure) return finish('Denied', failure);
  if (g.write && settings.incident) return finish('Denied', 'incident_active');
  const cost = a.op === refund ? Number(a.args.amount_cents) : 0;
  const review = cost > settings.threshold ? 'amount_needs_review' : g.review;
  if (!choice && review && (review !== 'write_needs_approval' || settings.reviewWrites))
    return finish('Pending', review);
  const after = {calls: usage.calls + 1, spent: usage.spent + cost};
  const detail = cost
    ? `The refund used ${usd(cost)} of the ${usd(settings.budget)} budget. ${usd(settings.budget - after.spent)} remains.`
    : `${g.provider} accepted this simulated action. The agent received only the permitted response fields.`;
  const result = finish(choice ? 'Approved' : 'Allowed', 'allow', detail, {
    usage: after,
    mock: mock(a, base.requestId),
  });
  return {...result, usage: {...session.usage, [grantKey(g)]: after}};
}
