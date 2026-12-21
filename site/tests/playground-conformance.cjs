// Compile the same pure TS modules as the Playground, without requiring a browser or wallet.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'signet-sim-'));
process.on('exit', () => fs.rmSync(dir, {recursive: true, force: true}));
execFileSync(
  process.execPath,
  [
    require.resolve('typescript/bin/tsc'),
    'src/playground/simulator.ts',
    'src/playground/cedar.ts',
    'src/playground/exchange.ts',
    '--module',
    'commonjs',
    '--target',
    'es2022',
    '--strict',
    '--skipLibCheck',
    '--outDir',
    dir,
  ],
  {stdio: 'inherit'},
);
const {execute, revoke, grantFailure, grantKey, fresh, usageFor, amount} = require(
  path.join(dir, 'simulator.js'),
);
const {scenarios} = require(path.join(dir, 'scenarios.js'));
const {exchange} = require(path.join(dir, 'exchange.js'));
const [support, coding, team, assistant] = scenarios;
const fixture = (id, file) =>
  JSON.parse(
    fs.readFileSync(
      path.join(__dirname, '../../tests/fixtures/playground/scenarios', id, file + '.json'),
      'utf8',
    ),
  );
const response = (f) => JSON.parse(f.capture.response.body);
const request = (f) => JSON.parse(f.capture.request.body).params.message.parts[0].data;
const decisions = (t) =>
  response(t.frames.find((f) => f.beat === 'security-events')).events.filter(
    (e) => e.event_type === 'pdp.evaluated',
  );
for (const s of [support, coding]) {
  const t = fixture(s.id, 'trace'),
    native = decisions(t);
  const beats = fixture(s.id, 'beats').beats;
  let session = fresh(),
    cursor = 0,
    dispatches = 0;
  const grant = fixture(s.id, 'cartridge').initial_grant;
  assert.equal(grant.limit_calls, s.grants[0].limit);
  if (s === support) assert.equal(grant.budget_max, session.settings.budget);
  for (const f of t.frames) {
    if (f.beat === 'security-events') continue;
    const approval = f.beat.endsWith('-approval');
    const step = approval ? cursor - 1 : cursor++;
    const action = s.steps[step];
    if (!approval) assert.equal(f.beat, beats[step].id);
    const before = session;
    session = execute(s, session, step, action, approval ? 'approve' : undefined);
    const entry = session.log.at(-1);
    const body = response(f);
    if (action.kind === 'incident') {
      assert.equal(session.settings.incident, body.authorization.wallet_labels.incident === 'active');
      continue;
    }
    const data = approval ? body : request(f);
    const wire = exchange(s, session, entry.action, entry);
    const message = wire.request.body.params.message;
    const payload = message.parts[0].data;
    assert.equal(wire.request.body.method, 'SendMessage');
    assert.equal(message.messageId, entry.requestId);
    assert.equal(payload.wallet_did, wire.request.headers['a2a-target-did']);
    assert.match(payload.wallet_did, /^did:webvh:Qm[1-9A-HJ-NP-Za-km-z]{44}:wallet[.]example$/);
    assert.deepEqual(payload.args, entry.action.args);
    assert.equal(wire.response.status, f.capture.response.status);
    const reply = wire.response.body;
    if (approval) {
      assert.equal(reply.state, body.state);
      assert.equal(reply.iss, wire.events[0].agent_did);
      assert.equal(reply.id, wire.events.find((e) => e.event_type === 'task.auth_required').task_id);
    } else {
      assert.equal(reply.id, entry.requestId);
      assert.deepEqual(reply.error, body.error);
      if (body.result) {
        assert.equal(reply.result.task.status.state, body.result.task.status.state);
        assert.equal(reply.result.task.metadata.grant_id, payload.grant_id);
        assert.equal(reply.result.task.id, wire.events.at(-1).task_id);
      }
    }
    for (const event of wire.events) {
      assert.equal(event.request_id, entry.requestId);
      assert.equal(event.wallet_did, payload.wallet_did);
      assert.ok(wire.request.headers['signature-input'].includes(event.agent_did + '#authentication'));
      assert.equal(event.grant_id, payload.grant_id);
    }
    if (action.kind === 'retry') {
      const original = exchange(s, before, before.log.at(-1).action, before.log.at(-1));
      assert.deepEqual(original.request.body, wire.request.body);
      assert.equal(reply.result.task.id, original.response.body.id);
      assert.equal(reply.result.task.contextId, original.response.body.context_id);
      assert.deepEqual(reply.result.task.artifacts[0].parts[0].data, original.response.body.artifact);
      assert.notEqual(original.request.headers['signature-input'], wire.request.headers['signature-input']);
    }
    assert.equal(data.op, action.op);
    assert.deepEqual(entry.action.args, approval ? data.payload.args : data.args);
    if (action.kind === 'retry') {
      assert.equal(entry.status, 'Cached');
      assert.equal(entry.requestId, before.log.at(-1).requestId);
      assert.deepEqual(before.usage, session.usage);
    } else {
      const expected = native.find((e) => e.request_id === data.request_id && e.surface === f.capture.kind);
      assert.equal(entry.reason, expected.reason_code, f.beat);
      assert.equal(
        entry.status,
        {allow: approval ? 'Approved' : 'Allowed', step_up: 'Pending', deny: 'Denied'}[expected.decision],
        f.beat,
      );
      if (entry.mock) {
        dispatches++;
        assert.deepEqual(entry.mock.output, body.artifact ?? body.result.task.artifacts[0].parts[0].data);
      }
    }
    assert.equal(dispatches, f.capture.mock_requests.filter((v) => v.startsWith('POST ')).length, f.beat);
  }
  assert.equal(cursor, s.steps.length);
  if (s === support) assert.deepEqual(usageFor(session, s.grants[0]), {calls: 2, spent: 5800});
  console.log('Native decision, usage and output parity:', s.title);
}
// Retired S3 traces exercise only shared grant checks. No URL signing in the simulator.
for (const [id, beats] of [
  ['finbrief-s3', ['payroll-injection', 'second-read', 'quota-exhausted']],
  ['cedar-contextual-guardrails', ['clamped-read', 'narrow-only-proof']],
]) {
  const t = fixture(id, 'trace'),
    g = fixture(id, 'cartridge').initial_grant;
  for (const beat of beats) {
    const data = request(t.frames.find((f) => f.beat === beat));
    const d = decisions(t).find((e) => e.request_id === data.request_id).authorization;
    const failure = grantFailure(
      {op: data.op, scope: g.target, limit: g.limit_calls},
      {...data.args},
      {calls: d.evidence.used_calls, spent: 0},
      fresh().settings,
    );
    assert.equal(failure || 'allow', d.reason_code, beat);
  }
}
const act = (s, state, i, choice) => execute(s, state, i, s.steps[i], choice);
for (const [s, statuses] of [
  [team, ['Allowed', 'Allowed', 'Allowed', 'Denied', 'Pending', 'Allowed', 'Allowed', 'Allowed', 'Denied']],
  [assistant, ['Allowed', 'Allowed', 'Allowed', 'Drafted', 'Pending', 'Pending']],
]) {
  let state = fresh();
  for (const [i, status] of statuses.entries()) {
    state = act(s, state, i);
    assert.equal(state.log.at(-1).status, status, s.steps[i].title);
    if (state.pending) {
      const approved = act(s, state, 0, 'approve');
      assert.deepEqual(approved.log.at(-1).action, s.steps[i]);
      assert.equal(approved.log.at(-1).status, 'Approved');
      assert.equal(act(s, approved, i, 'approve'), approved);
      state = approved;
    }
  }
}
const pending = act(support, fresh(), 1);
const partial = act(support, act(support, fresh(), 0), 1);
const revoked = revoke(partial, support.grants[0]);
const rejected = revoked.log.at(-1);
assert.equal(revoked.pending, undefined);
assert.equal(rejected.requestId, partial.pending.requestId);
assert.equal(rejected.reason, 'grant_revoked');
assert.equal(rejected.status, 'Denied');
assert.equal(rejected.mock, undefined);
assert.equal(revoked.usage, partial.usage);
assert.equal(partial.pending.status, 'Pending');
assert.equal(revoke(revoked, support.grants[0]), revoked);
assert.equal(act(support, revoked, 1, 'approve'), revoked);
assert.equal(act(support, revoked, 0).log.at(-1).reason, 'grant_revoked');
const after = exchange(support, revoked, rejected.action, rejected);
const before = exchange(support, partial, partial.pending.action, partial.pending);
assert.equal(after.response.body.id, before.response.body.result.task.id);
assert.equal(after.response.body.state, 'TASK_STATE_REJECTED');
assert.equal(after.events.at(-1).event_type, 'grant.revoked');
const commentPending = act(coding, fresh(), 0);
const other = revoke(
  commentPending,
  coding.grants.find((g) => g.op !== commentPending.pending.action.op),
);
assert.equal(other.pending, commentPending.pending);
assert.equal(act(coding, other, 0, 'approve').log.at(-1).status, 'Approved');
for (const [change, expected] of [
  [{revoked: [grantKey(support.grants[0])]}, 'grant_revoked'],
  [{incident: true}, 'incident_active'],
  [{budget: 3000}, 'grant_budget_exceeded'],
]) {
  const result = act(support, {...pending, settings: {...pending.settings, ...change}}, 1, 'approve');
  assert.equal(result.log.at(-1).reason, expected);
  assert.deepEqual(result.usage, {});
}
assert.equal(act(assistant, act(assistant, fresh(), 4), 4, 'deny').log.at(-1).reason, 'owner_denied');
for (const [value, cents] of [
  ['0.01', 1],
  ['0.001', 0],
  ['-1', 0],
  ['12.34', 1234],
])
  assert.equal(amount(value), cents);
console.log('Shared grant checks, simulated workflows and owner review tests passed');

const {examples} = require(path.join(dir, 'cedar.js'));
for (const scenario of scenarios) {
  for (const grant of scenario.grants) {
    const rules = examples(grant, fresh().settings);
    assert.ok(rules.length);
    for (const rule of rules) {
      assert.ok(rule.source.includes('action == Action::"' + grant.op + '"'));
      if (rule.source.includes('@effect("step_up")')) {
        assert.ok(rule.source.includes('!context.approved_step_ups.contains("' + rule.id + '@1")'));
      }
    }
    assert.equal(
      rules.some((r) => r.id === 'incident-kill-switch'),
      !!grant.write,
    );
  }
}
assert.match(
  examples(support.grants[0], {...fresh().settings, threshold: 2550})[0].source,
  /context.cost.amount > 2550/,
);
assert.ok(
  !examples(coding.grants[0], {...fresh().settings, reviewWrites: false}).some(
    (rule) => rule.id === 'write-approval',
  ),
);
console.log('Cedar examples match grant operations, thresholds and review settings');
