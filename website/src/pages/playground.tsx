import React, {useEffect, useState} from 'react';
import Layout from '@theme/Layout';
import useBaseUrl from '@docusaurus/useBaseUrl';
import styles from './playground.module.css';

type Scope = {target: Record<string, unknown>; limit_calls: number; budget_max?: number | null; expires_in: number; step_up: boolean};
type Scenario = {operation: string; title: string; domain: string; description: string; actors: {agent: string; owner: string}; initial_grant: Scope; additional_grants?: (Scope & {operation: string})[]};
type Capture = {kind: string; request?: {body: string; headers: Record<string, string>}; response: {status: number; body: string}};
type Frame = {beat: string; capture: Capture};
type Trace = {status: string; signet_version: string; frames: Frame[]; provider_response?: unknown; projected_response?: unknown};
type Entry = {slug: string; scenario: Scenario};
type LoadState = {kind: 'loading'} | {kind: 'error'; message: string} | {kind: 'ready'; entries: Entry[]};
type PolicyDoc = {id: string; file: string; source: string};
type BootstrapFile = {policies?: {id: string; file: string}[]};
type TraceState = {kind: 'loading'} | {kind: 'error'; message: string} | {kind: 'ready'; trace: Trace; narration: Record<string, Narration>; policies: PolicyDoc[]};
type BeatsFile = {beats: {id: string; title: string; explain?: string}[]; narration?: Record<string, Narration>};
type Narration = {title?: string; explain: string};

function outcome(frame: Frame): 'ok' | 'paused' | 'warn' | 'deny' | 'neutral' {
  if (frame.capture.response.status === 403) return 'deny';
  if (frame.capture.response.status === 401) return 'warn';
  try {
    const body = JSON.parse(frame.capture.response.body);
    const task = body?.result?.task ?? body?.task;
    if (task?.status?.state === 'TASK_STATE_AUTH_REQUIRED') return 'paused';
    if (body?.state === 'TASK_STATE_COMPLETED') return 'ok';
  } catch { /* owner-api frames may not be JSON */ }
  return frame.capture.response.status < 400 ? 'ok' : 'neutral';
}

function pretty(value: unknown): string {
  if (typeof value === 'string') {
    try { return JSON.stringify(JSON.parse(value), null, 2); } catch { return value; }
  }
  return JSON.stringify(value, null, 2);
}
function label(beat: string): string { return beat.replace(/-/g, ' ').replace(/^./, c => c.toUpperCase()); }
async function readJson<T>(url: string): Promise<T> {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`Could not load scenario (${response.status}).`);
  return response.json() as Promise<T>;
}

export default function Playground() {
  const root = useBaseUrl('/playground/scenarios/');
  const [state, setState] = useState<LoadState>({kind: 'loading'});
  const [selected, setSelected] = useState('');
  const [traceState, setTraceState] = useState<TraceState>({kind: 'loading'});
  const [step, setStep] = useState(0);
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const index = await readJson<{scenarios: string[]}>(`${root}index.json`);
      if (!Array.isArray(index.scenarios) || !index.scenarios.length || index.scenarios.some(slug => !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug))) throw new Error('No valid scenario is available.');
      const entries = await Promise.all(index.scenarios.map(async slug => ({slug, scenario: await readJson<Scenario>(`${root}${slug}/cartridge.json`)})));
      if (!cancelled) { setState({kind: 'ready', entries}); setSelected(entries[0].slug); }
    })().catch(error => {
      if (!cancelled) setState({kind: 'error', message: error instanceof Error ? error.message : 'Unable to load the walkthrough.'});
    });
    return () => { cancelled = true; };
  }, [root]);
  useEffect(() => {
    if (!selected) return;
    let cancelled = false;
    setTraceState({kind: 'loading'});
    setStep(0);
    Promise.all([
      readJson<Trace>(`${root}${selected}/trace.json`),
      fetch(`${root}${selected}/beats.json`).then(r => r.ok ? r.json() as Promise<BeatsFile> : {beats: []} as BeatsFile),
      fetch(`${root}${selected}/bootstrap.json`).then(r => r.ok ? r.json() as Promise<BootstrapFile> : {} as BootstrapFile),
    ]).then(async ([trace, beatsFile, bootstrapFile]) => {
      if (!Array.isArray(trace.frames) || !trace.frames.length) throw new Error('The recorded walkthrough is empty.');
      const narration: Record<string, Narration> = {};
      for (const beat of beatsFile.beats ?? []) narration[beat.id] = beat.explain ? {title: beat.title, explain: beat.explain} : {explain: beat.title};
      for (const [id, item] of Object.entries(beatsFile.narration ?? {})) narration[id] = {...narration[id], ...item};
      const policies: PolicyDoc[] = (await Promise.all((bootstrapFile.policies ?? []).map(async pol => {
        try {
          const response = await fetch(`${root}${selected}/${pol.file}`);
          if (!response.ok) return null;
          return {id: pol.id, file: pol.file, source: (await response.text()).trim()};
        } catch { return null; }
      }))).filter((item): item is PolicyDoc => item !== null);
      if (!cancelled) setTraceState({kind: 'ready', trace, narration, policies});
    }).catch(error => {
      if (!cancelled) setTraceState({kind: 'error', message: error instanceof Error ? error.message : 'Unable to load the walkthrough.'});
    });
    return () => { cancelled = true; };
  }, [root, selected]);
  const entry = state.kind === 'ready' ? state.entries.find(item => item.slug === selected) : undefined;
  return <Layout title="Playground" description="Explore a recorded Signet wallet exchange">
    <main className={styles.page}>
      <header className={styles.intro}><p className={styles.eyebrow}>SIGNET / PLAYGROUND</p><h1>Watch a wallet make the call.</h1><p>Follow a real recorded exchange between an external agent and an owner-controlled wallet. Signet uses no language model to make authorization decisions.</p></header>
      <div className={styles.banner} role="status"><strong>{traceState.kind === 'ready' && traceState.trace.status === 'ci-recorded' ? 'CI-RECORDED TRACE' : 'LOCAL RECORDED TRACE'}</strong><span> · Demo credentials only · No live wallet is contacted</span></div>
      {state.kind === 'loading' && <p>Loading the recorded walkthrough…</p>}
      {state.kind === 'error' && <p role="alert">{state.message}</p>}
      {state.kind === 'ready' && <div className={styles.picker}><label htmlFor="scenario">Scenario</label><select id="scenario" value={selected} onChange={event => setSelected(event.target.value)}>{state.entries.map(entry => <option key={entry.slug} value={entry.slug}>{entry.scenario.title}</option>)}</select></div>}
      {traceState.kind === 'loading' && <p>Loading the recorded walkthrough…</p>}
      {traceState.kind === 'error' && <p role="alert">{traceState.message}</p>}
      {entry && traceState.kind === 'ready' && <Walkthrough scenario={entry.scenario} trace={traceState.trace} narration={traceState.narration} policies={traceState.policies} step={step} setStep={setStep} />}
    </main>
  </Layout>;
}

type SecurityEvent = {event_type?: string; outcome?: string; reason_code?: string | null; request_id?: string | null; task_id?: string | null};
type WalletStepState = {
  callsUsed: Record<string, number>;
  budgetUsed: Record<string, number>;
  walletLabels: Record<string, string>;
  decisionTitle: string;
  decisionTone: 'ok' | 'warn' | 'deny' | 'neutral';
  matchedEvent?: SecurityEvent;
  eventCount: number;
};

function parseJson(text: string): Record<string, any> | null {
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch { return null; }
}

function frameMeta(frame: Frame) {
  const reqBody = frame.capture.request ? parseJson(frame.capture.request.body) : null;
  const data = reqBody?.params?.message?.parts?.[0]?.data;
  const resBody = parseJson(frame.capture.response.body);
  const task = resBody?.result?.task ?? resBody?.result;
  const taskId: string | undefined = typeof task?.id === 'string' ? task.id : typeof resBody?.id === 'string' ? resBody.id : undefined;
  const taskState: string | undefined = task?.status?.state ?? resBody?.state;
  const amountCents: number | undefined = typeof data?.args?.amount_cents === 'number' ? data.args.amount_cents : undefined;
  return {
    requestId: typeof data?.request_id === 'string' ? data.request_id : undefined,
    op: typeof data?.op === 'string' ? data.op : undefined,
    amountCents,
    taskId,
    taskState,
    resBody,
  };
}

function deriveWalletState(frames: Frame[], step: number): WalletStepState {
  const callsUsed: Record<string, number> = {};
  const budgetUsed: Record<string, number> = {};
  const walletLabels: Record<string, string> = {};
  const taskMeta = new Map<string, {op?: string; amountCents?: number}>();
  const completedTasks = new Set<string>();

  for (let i = 0; i <= step && i < frames.length; i++) {
    const meta = frameMeta(frames[i]);
    if (meta.taskId && meta.op && !taskMeta.has(meta.taskId)) {
      taskMeta.set(meta.taskId, {op: meta.op, amountCents: meta.amountCents});
    }
    const labels = meta.resBody?.authorization?.wallet_labels;
    if (labels && typeof labels === 'object') {
      for (const [k, v] of Object.entries(labels)) {
        if (typeof v === 'string') walletLabels[k] = v;
      }
    }
    if (meta.taskId && meta.taskState === 'TASK_STATE_COMPLETED' && !completedTasks.has(meta.taskId)) {
      completedTasks.add(meta.taskId);
      const origin = taskMeta.get(meta.taskId);
      const op = meta.op ?? origin?.op;
      const amt = meta.amountCents ?? origin?.amountCents;
      if (op) {
        callsUsed[op] = (callsUsed[op] ?? 0) + 1;
        if (typeof amt === 'number') budgetUsed[op] = (budgetUsed[op] ?? 0) + amt;
      }
    }
  }

  const eventsFrame = frames.find(item => item.beat === 'security-events');
  const allEvents: SecurityEvent[] = Array.isArray(parseJson(eventsFrame?.capture.response.body ?? '')?.events)
    ? (parseJson(eventsFrame!.capture.response.body)!.events as SecurityEvent[])
    : [];

  const current = frames[step];
  const curMeta = frameMeta(current);
  const curOutcome = outcome(current);
  let matchedEvent: SecurityEvent | undefined;
  let decisionTitle = 'Allowed';
  let decisionTone: 'ok' | 'warn' | 'deny' | 'neutral' = curOutcome === 'paused' ? 'warn' : curOutcome;

  if (current.beat === 'security-events') {
    decisionTitle = `${allEvents.length} audit events exported`;
    decisionTone = 'neutral';
  } else if (curMeta.resBody?.authorization?.wallet_labels) {
    decisionTitle = 'Wallet labels updated';
    decisionTone = (walletLabels.incident === 'active' || walletLabels.change_freeze === 'active') ? 'deny' : 'warn';
  } else if (current.beat === 'tamper-body') {
    matchedEvent = allEvents.find(e => e.reason_code === 'digest_mismatch');
    decisionTitle = 'Rejected · tampered body';
    decisionTone = 'deny';
  } else if (current.beat === 'replay-proof') {
    matchedEvent = allEvents.find(e => e.reason_code === 'replay_jti');
    decisionTitle = 'Rejected · replayed proof';
    decisionTone = 'deny';
  } else if (current.beat === 'expired-link') {
    matchedEvent = allEvents.find(e => e.event_type === 'task.expired_view');
    decisionTitle = 'Expired · URL redacted';
    decisionTone = 'warn';
  } else if (current.beat === 'expired-retry' || current.beat === 'network-retry') {
    matchedEvent = allEvents.find(e => e.event_type === 'task.idempotent_replay' && (!curMeta.requestId || e.request_id === curMeta.requestId));
    decisionTitle = current.beat === 'expired-retry' ? 'Cached expired task · no re-mint' : 'Idempotent replay · cached receipt';
    decisionTone = 'ok';
  } else if (current.capture.kind === 'owner' && (current.beat === 'owner-approval' || current.beat.endsWith('-approval'))) {
    matchedEvent = allEvents.find(e => e.event_type === 'task.approved' && (!curMeta.taskId || e.task_id === curMeta.taskId));
    decisionTitle = 'Owner approved · executed';
    decisionTone = 'ok';
  } else if (curOutcome === 'paused') {
    matchedEvent = allEvents.find(e => e.request_id === curMeta.requestId && e.outcome === 'step_up')
      ?? allEvents.find(e => e.event_type === 'task.auth_required' && e.request_id === curMeta.requestId);
    decisionTitle = 'Paused · awaiting owner';
    decisionTone = 'warn';
  } else if (curOutcome === 'deny') {
    matchedEvent = allEvents.find(e => e.request_id === curMeta.requestId && e.outcome === 'deny' && e.reason_code && e.reason_code !== 'allow')
      ?? allEvents.find(e => e.request_id === curMeta.requestId && e.outcome === 'denied');
    decisionTitle = 'Denied by wallet';
    decisionTone = 'deny';
  } else if (curOutcome === 'warn') {
    matchedEvent = allEvents.find(e => e.event_type === 'a2a.auth_rejected');
    decisionTitle = 'Rejected at perimeter';
    decisionTone = 'deny';
  } else {
    matchedEvent = allEvents.find(e => e.event_type === 'task.completed' && (!curMeta.taskId || e.task_id === curMeta.taskId))
      ?? allEvents.find(e => e.request_id === curMeta.requestId);
    decisionTitle = 'Allowed within grant';
    decisionTone = 'ok';
  }

  return {callsUsed, budgetUsed, walletLabels, decisionTitle, decisionTone, matchedEvent, eventCount: allEvents.length};
}

function formatCents(cents: number): string {
  return `$${(cents / 100).toFixed(2)}`;
}

const HEADER_GLOSSARY: [string, string][] = [
  ['a2a-target-did', 'Binds the request to this wallet DID so it cannot be forwarded to another wallet.'],
  ['content-digest', 'SHA-256 of the exact request body below — changing a single byte breaks verification.'],
  ['signature-input', 'Lists the signed headers, the caller’s did:webvh key ID, a single-use nonce, and a ≤120 s window.'],
  ['signature', 'Ed25519 signature verified against the caller’s DID history before any policy or grant runs.'],
];

function policyTriggered(policy: PolicyDoc, walletState: WalletStepState, frame: Frame): boolean {
  const reason = walletState.matchedEvent?.reason_code;
  if (reason && reason !== 'allow' && policy.source.includes(`"${reason}"`)) return true;
  const meta = frameMeta(frame);
  const artifact = meta.resBody?.result?.task?.artifacts?.[0]?.parts?.[0]?.data ?? meta.resBody?.artifact;
  if (typeof artifact?.ttl_seconds === 'number' && artifact.ttl_seconds < 60 && policy.source.includes('max_ttl_secs')) return true;
  return false;
}

function Walkthrough({scenario, trace, narration, policies, step, setStep}: {scenario: Scenario; trace: Trace; narration: Record<string, Narration>; policies: PolicyDoc[]; step: number; setStep: (step: number) => void}) {
  const frame = trace.frames[step];
  const said = (id: string): Narration => narration[id] ?? {explain: ''};
  const outcomeOf = outcome(frame);
  const walletState = deriveWalletState(trace.frames, step);
  const nextIsApproval = step + 1 < trace.frames.length && (trace.frames[step + 1].beat === 'owner-approval' || trace.frames[step + 1].beat.endsWith('-approval'));
  const approval = trace.frames.find(item => item.beat === 'owner-approval' || item.beat.endsWith('-approval'));
  const events = trace.frames.find(item => item.beat === 'security-events');
  const allGrants: (Scope & {operation: string})[] = [{operation: scenario.operation, ...scenario.initial_grant}, ...(scenario.additional_grants ?? [])];
  return <>
    <div className={styles.scenarioHeading}><div><p className={styles.eyebrow}>{scenario.domain}</p><h2>{scenario.title}</h2><p>{scenario.description}</p></div><span>{trace.signet_version}</span></div>
    <div className={styles.console}>
      <section className={styles.panel} aria-labelledby="agent-title"><div className={styles.panelTitle}><span>01</span><h3 id="agent-title">External agent</h3></div><p className={styles.muted}>{scenario.actors.agent} · recorded actions</p>
        <ol className={styles.steps}>{trace.frames.map((item, index) => {
          const kind = outcome(item);
          return <li key={`${item.beat}-${index}`}><button type="button" aria-current={index === step ? 'step' : undefined} onClick={() => setStep(index)}><span className={`${styles.dot} ${styles[`dot_${kind}`]}`} aria-hidden="true" /><span>{String(index + 1).padStart(2, '0')}</span>{said(item.beat).title ?? label(item.beat)}</button></li>;
        })}</ol>
        <p className={styles.legend}><span className={`${styles.dot} ${styles.dot_ok}`} /> allowed · <span className={`${styles.dot} ${styles.dot_paused}`} /> paused for owner · <span className={`${styles.dot} ${styles.dot_deny}`} /> denied</p>
      </section>
      <section className={styles.panel} aria-labelledby="wire-title"><div className={styles.panelTitle}><span>02</span><h3 id="wire-title">Wire inspector</h3></div>
        <div className={styles.current}><div><p className={styles.eyebrow}>STEP {step + 1} / {trace.frames.length}</p><h4>{said(frame.beat).title ?? label(frame.beat)}</h4></div><span className={`${styles.status} ${styles[`status_${outcomeOf === 'paused' ? 'warn' : outcomeOf}`]}`}>{outcomeOf === 'paused' ? 'HTTP 200 · paused for owner' : `HTTP ${frame.capture.response.status}`}</span></div>
        {said(frame.beat).explain && <p className={styles.explain}>{said(frame.beat).explain}</p>}
        {outcomeOf === 'paused' && <div className={styles.pauseCallout}><span>Task paused (<code>TASK_STATE_AUTH_REQUIRED</code>) — waiting for the owner before any upstream call runs.</span>{nextIsApproval && <button type="button" onClick={() => setStep(step + 1)}>See owner approval →</button>}</div>}
        {frame.capture.request ? <>
          <h5>Signed request headers</h5>
          <pre>{pretty(frame.capture.request.headers)}</pre>
          <details className={styles.glossary}><summary>What these headers prove</summary><dl>{HEADER_GLOSSARY.filter(([key]) => Object.hasOwn(frame.capture.request!.headers, key)).map(([key, text]) => <div key={key}><dt>{key}</dt><dd>{text}</dd></div>)}</dl></details>
          <h5>Exact request body</h5>
          <pre>{pretty(frame.capture.request.body)}</pre>
        </> : <p className={styles.muted}>This step was sent directly to the loopback Owner Control API (<code>/api/v1</code>).</p>}
        <h5>Response</h5><pre>{pretty(frame.capture.response.body)}</pre>
        {trace.provider_response != null && trace.projected_response != null && <details className={styles.diffBox}><summary>Provider response and wallet output <span className={styles.diffHint}>· see stripped fields</span></summary><div className={styles.diff}><div><h5>Demo provider response</h5><pre>{pretty(trace.provider_response)}</pre></div><div><h5>Wallet output</h5><pre>{pretty(trace.projected_response)}</pre></div></div></details>}
        <div className={styles.navigation}><button type="button" disabled={step === 0} onClick={() => setStep(step - 1)}>Previous</button><button type="button" disabled={step === trace.frames.length - 1} onClick={() => setStep(step + 1)}>Next step →</button></div>
      </section>
      <section className={styles.panel} aria-labelledby="owner-title"><div className={styles.panelTitle}><span>03</span><h3 id="owner-title">Owner wallet</h3></div><p className={styles.muted}>{scenario.actors.owner} · step {step + 1} state</p>
        <div className={`${styles.decisionCard} ${styles[`decision_${walletState.decisionTone}`]}`}>
          <p className={styles.eyebrow}>DECISION AT THIS STEP</p>
          <p className={styles.decisionTitle}>{walletState.decisionTitle}</p>
          {walletState.matchedEvent && <div className={styles.eventMeta}><code>{walletState.matchedEvent.event_type}</code>{walletState.matchedEvent.reason_code && <> · <code>{walletState.matchedEvent.reason_code}</code></>}</div>}
          {walletState.walletLabels.incident === 'active' && <p className={styles.killBadge}>KILL SWITCH ACTIVE · incident=active</p>}
          {walletState.walletLabels.change_freeze === 'active' && <p className={styles.killBadge}>CHANGE FREEZE ACTIVE · change_freeze=active</p>}
          {Object.entries(walletState.walletLabels).filter(([k, v]) => !((k === 'incident' || k === 'change_freeze') && v === 'active')).length > 0 && <div className={styles.labelPills}>{Object.entries(walletState.walletLabels).filter(([k, v]) => !((k === 'incident' || k === 'change_freeze') && v === 'active')).map(([k, v]) => <span key={k} className={styles.labelPill}>{k}={v}</span>)}</div>}
        </div>
        <div className={styles.policySection}>
          <p className={styles.eyebrow}>RECORDED REGO POLICIES</p>
          <p className={styles.grantHint}>This recording predates ADR-0019. Current wallets evaluate Cedar policies.</p>
          {policies.length === 0 ? <p className={styles.grantHint}>Recorded default Rego policy (<code>allow</code> unless grant requires step-up).</p> : policies.map(pol => {
            const active = policyTriggered(pol, walletState, frame);
            return <details key={`${pol.id}-${step}-${active}`} open={active} className={`${styles.policyCard} ${active ? styles.policyTriggered : ''}`}>
              <summary><span><code>{pol.id}</code></span>{active && <span className={styles.triggeredTag}>TRIGGERED</span>}</summary>
              <pre>{pol.source}</pre>
            </details>;
          })}
        </div>
        <div className={styles.scope}>
          <p className={styles.eyebrow}>GRANT USAGE THROUGH STEP {step + 1}</p>
          {allGrants.map((grant, idx) => {
            const usedCalls = walletState.callsUsed[grant.operation] ?? 0;
            const callPct = Math.min(100, Math.round((usedCalls / Math.max(1, grant.limit_calls)) * 100));
            const usedBudget = walletState.budgetUsed[grant.operation] ?? 0;
            const budgetPct = grant.budget_max ? Math.min(100, Math.round((usedBudget / grant.budget_max) * 100)) : 0;
            return <div key={`${grant.operation}-${idx}`} className={idx > 0 ? styles.extraGrant : undefined}>
              <p className={styles.grantOp}>{grant.operation}</p>
              <pre>{pretty(grant.target)}</pre>
              <p>{grant.limit_calls} calls{grant.budget_max != null ? ` · budget ${grant.budget_max} cents` : ''} · grant lasts up to {grant.expires_in} seconds</p>
              <div className={styles.meterRow}><span>Calls used</span><span>{usedCalls} / {grant.limit_calls}</span></div>
              <div className={styles.meterTrack}><div className={`${styles.meterFill} ${usedCalls >= grant.limit_calls ? styles.meterFull : ''}`} style={{width: `${callPct}%`}} /></div>
              {grant.budget_max != null && <>
                <div className={styles.meterRow}><span>Budget used</span><span>{formatCents(usedBudget)} / {formatCents(grant.budget_max)}</span></div>
                <div className={styles.meterTrack}><div className={`${styles.meterFill} ${usedBudget >= grant.budget_max ? styles.meterFull : ''}`} style={{width: `${budgetPct}%`}} /></div>
              </>}
              <p className={styles.grantHint}>{grant.step_up ? 'Every use requires approval.' : 'The grant does not require approval on every use; policies may require it.'}</p>
            </div>;
          })}
        </div>
        <p className={styles.muted}>The wallet evaluated each request against the approved scope and kept the demo credential sealed.</p>
        {approval && <details><summary>Owner approval response</summary><pre>{pretty(approval.capture.response.body)}</pre></details>}
        {events && <details><summary>All recorded security events ({walletState.eventCount})</summary><pre>{pretty(events.capture.response.body)}</pre></details>}
        <p className={styles.note}>These are recorded controls and responses. They cannot approve, revoke, or invoke a live wallet.</p>
      </section>
    </div>
  </>;
}
