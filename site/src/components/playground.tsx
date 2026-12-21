import React, {useEffect, useRef, useState} from 'react';
import {exchange} from '../playground/exchange';
import {examples} from '../playground/cedar';
import {scenarios, refund, send} from '../playground/scenarios';
import type {Action, Grant, Scenario} from '../playground/scenarios';
import {
  amount,
  execute,
  fresh,
  grantFor,
  grantKey,
  invalid,
  revoke,
  usageFor,
  usd,
} from '../playground/simulator';
import type {Session, Entry, Settings} from '../playground/simulator';
import s from './playground.module.css';

function Icon({name}: {name: string}) {
  const file = '/media/icons.svg';
  return (
    <svg
      aria-hidden="true"
      width="17"
      height="17"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <use href={file + '#' + name} />
    </svg>
  );
}

const sections = ['Playground', 'Approvals', 'Audit log', 'Policies'] as const;
type Section = (typeof sections)[number];
export default function Playground() {
  const [selected, setSelected] = useState(scenarios[0].id);
  const scenario = scenarios.find((x) => x.id === selected)!;
  const [sessions, setSessions] = useState<Record<string, Session>>(() =>
    Object.fromEntries(scenarios.map((x) => [x.id, fresh()])),
  );
  const [section, setSection] = useState<Section>('Playground');
  const [theme, setTheme] = useState('dark');
  useEffect(() => {
    setTheme(document.documentElement.dataset.palette || 'dark');
  }, []);
  const home = '/';
  const brand = '/media/brand.svg';
  return (
    <div className={s.page}>
      <header className={s.header}>
        <div className={s.wrap}>
          <a href={home} className={s.brand}>
            <img src={brand} alt="" />
            Signet
          </a>
          <nav aria-label="Playground views">
            {sections.map((name) => (
              <button
                key={name}
                aria-current={name === section ? 'page' : undefined}
                onClick={() => setSection(name)}
              >
                {name}
              </button>
            ))}
          </nav>
          <div className={s.themes}>
            {['light', 'dark'].map((mode) => (
              <button
                key={mode}
                aria-label={mode + ' theme'}
                aria-pressed={theme === mode}
                onClick={() => {
                  document.documentElement.dataset.palette = mode;
                  setTheme(mode);
                  try {
                    localStorage.setItem('signet-theme', mode);
                  } catch {
                    /* Keep the preference in memory. */
                  }
                }}
              >
                <Icon name={mode === 'light' ? 'sun' : 'moon'} />
              </button>
            ))}
          </div>
        </div>
      </header>
      <main className={s.wrap} id="playground">
        <Console
          key={selected}
          scenario={scenario}
          session={sessions[selected]}
          save={(session) => setSessions((old) => ({...old, [selected]: session}))}
          section={section}
          change={setSection}
          switchTo={(id) => {
            setSelected(id);
            setSection('Playground');
          }}
        />
      </main>
      <footer className={s.wrap}>
        <span>Reset starts this scenario over. Reloading clears all scenarios.</span>
        <span className={s.resources}>
          <a href="https://cognicellai.github.io/signet/wallet-owners/setup/">Set up Signet ↗</a>
          <a href="https://cognicellai.github.io/signet/">Manual ↗</a>
          <a href="https://github.com/CognicellAI/signet">GitHub ↗</a>
        </span>
      </footer>
    </div>
  );
}
const panels = ['Decision', 'Cedar', 'A2A request', 'Response', 'Provider', 'Events'] as const;
type Panel = (typeof panels)[number];
const tones = {
  Allowed: 'ok',
  Approved: 'ok',
  Denied: 'deny',
  Pending: 'warn',
  Updated: 'neutral',
  Drafted: 'neutral',
  Cached: 'neutral',
  Ready: 'neutral',
} as const;
const icons = {
  Allowed: 'circle-check',
  Approved: 'circle-check',
  Denied: 'ban',
  Pending: 'clock-3',
  Updated: 'shield-check',
  Drafted: 'file-text',
  Cached: 'rotate-ccw',
  Ready: 'play',
};
function Console({
  scenario,
  session,
  save,
  section,
  change,
  switchTo,
}: {
  scenario: Scenario;
  session: Session;
  save: (v: Session) => void;
  section: Section;
  change: (v: Section) => void;
  switchTo: (id: string) => void;
}) {
  const {steps} = scenario;
  const {log, pending, settings} = session;
  const [index, setIndex] = useState(() => log.at(-1)?.step ?? 0);
  const [selection, setSelection] = useState<number | undefined>(() => log.at(-1)?.seq);
  const [draft, setDraft] = useState<Action>(steps[index]);
  const [playing, setPlaying] = useState(false);
  const [panel, setPanel] = useState<Panel>('Decision');
  const [filter, setFilter] = useState('All');
  const [scope, setScope] = useState('');
  const [info, setInfo] = useState('');
  const dialog = useRef<HTMLDialogElement>(null);
  const activity = useRef<HTMLDivElement>(null);
  const entry = log.find((e) => e.seq === selection);
  const action = entry?.action ?? draft;
  const overview = section === 'Playground';
  const [generation, resetInputs] = useState(0);
  const next = entry ? index + 1 : index;
  const finished = next >= steps.length;
  const isPending = !!pending && pending.seq === entry?.seq;
  const stepsWithResults = steps.map((step, i) => ({
    step,
    i,
    event: log
      .slice()
      .reverse()
      .find((e) => e.step === i),
  }));
  const history = log
    .filter((e) =>
      section === 'Approvals' ? e.review || e.seq === pending?.seq : filter === 'All' || filter === e.status,
    )
    .slice()
    .reverse();
  const rows = overview
    ? stepsWithResults
    : history.map((event) => ({step: event.action, i: event.step, event}));
  const agents = Array.from(new Set(scenario.grants.map((g) => g.agent)));
  function preset(i: number) {
    const step = steps[i];
    return step.op === send && !step.kind && steps[i - 1]?.kind === 'draft' && session.draft
      ? {...step, args: session.draft}
      : step;
  }
  function choose(i: number, event?: Entry) {
    setPlaying(false);
    resetInputs((n) => n + 1);
    setIndex(i);
    setSelection(event?.seq);
    setDraft(event?.action ?? preset(i));
    setPanel('Decision');
  }
  function show(name: string, target = '') {
    setScope(target);
    setPlaying(false);
    setInfo(name);
    dialog.current?.showModal();
  }
  function reset() {
    resetInputs((n) => n + 1);
    save(fresh());
    setPlaying(false);
    setIndex(0);
    setDraft(steps[0]);
    setSelection(undefined);
    setPanel('Decision');
    setFilter('All');
    change('Playground');
  }
  function run(i: number, a: Action, choice?: 'approve' | 'deny', auto = false) {
    const updated = execute(scenario, session, i, a, choice);
    if (updated === session) return;
    const current = updated.log.at(-1)!;
    save(updated);
    setIndex(current.step);
    setSelection(current.seq);
    setDraft(current.action);
    setPanel('Decision');
    setPlaying(auto && !updated.pending && current.step < steps.length - 1);
  }
  function play() {
    if (playing) {
      setPlaying(false);
      return;
    }
    if (pending) {
      choose(pending.step, pending);
      return;
    }
    if (finished) return;
    run(next, entry ? preset(next) : draft, undefined, true);
  }
  useEffect(() => {
    if (!overview) {
      setPlaying(false);
      return;
    }
    if (!playing || finished || pending) return;
    const timer = setTimeout(() => run(next, preset(next), undefined, true), 3000);
    return () => clearTimeout(timer);
  }, [playing, overview, index, session, selection]);
  useEffect(() => {
    const list = activity.current;
    if (!overview || !list) return;
    const current = list.querySelector<HTMLButtonElement>('[aria-current="step"]');
    if (!current) return;
    const reveal = () => {
      const top = current.offsetTop - (list.firstElementChild?.clientHeight ?? 0);
      const bottom = current.offsetTop + current.offsetHeight;
      if (top < list.scrollTop) list.scrollTop = top;
      else if (bottom > list.scrollTop + list.clientHeight) list.scrollTop = bottom - list.clientHeight;
    };
    reveal();
    const observer = new ResizeObserver(reveal);
    observer.observe(list);
    observer.observe(current);
    return () => observer.disconnect();
  }, [overview, index, selection]);
  const status = entry?.status ?? 'Ready';
  const busy = !!pending && !isPending;
  const currentGrant = grantFor(scenario, action);
  const provider = scenario.grants.find((g) => g.op === action.op)?.provider ?? 'Local';
  const invalidDraft = invalid(draft);
  return (
    <>
      <div className={s.intro}>
        <h1>{section}</h1>
        <div className={s.controls}>
          <button className={s.secondary} onClick={reset}>
            <Icon name="rotate-ccw" />
            Reset
          </button>
          {overview && (
            <button
              className={s.primary}
              onClick={play}
              disabled={isPending || (!pending && (finished || (!entry && invalidDraft)))}
            >
              <Icon name={playing ? 'clock-3' : 'play'} />
              {playing
                ? 'Pause'
                : pending
                  ? 'Review request'
                  : finished
                    ? 'Complete'
                    : next === 0
                      ? 'Run scenario'
                      : 'Continue'}
            </button>
          )}
        </div>
      </div>
      <div className={s.line}>
        <label className={s.picker}>
          <Icon name="blocks" />
          <select value={scenario.id} aria-label="Scenario" onChange={(e) => switchTo(e.target.value)}>
            {scenarios.map((c) => (
              <option key={c.id} value={c.id}>
                {c.title}
              </option>
            ))}
          </select>
          <Icon name="chevron-down" />
        </label>
        <button className={s.simulated} onClick={() => show('About this simulation')}>
          <i />
          Simulated
        </button>
      </div>
      <p className={s.story}>{scenario.description}</p>
      {section === 'Policies' ? (
        <Policies
          {...{settings, scenario, session}}
          update={(v) => save({...session, settings: v})}
          onRevoke={(grant) => {
            const updated = revoke(session, grant);
            save(updated);
            if (pending && !updated.pending) choose(pending.step, updated.log.at(-1));
          }}
        />
      ) : (
        <>
          {overview && <Flow {...{scenario, session, action, entry, provider, show}} />}
          <div className={s.lower}>
            <section className={s.panel}>
              <div className={s.line}>
                <h2>
                  {overview
                    ? 'Scenario activity'
                    : section === 'Approvals'
                      ? 'Owner reviews'
                      : 'Activity history'}
                </h2>
                {overview ? (
                  <button
                    onClick={() => {
                      setFilter('All');
                      change('Audit log');
                    }}
                  >
                    Audit log ({log.length}) <Icon name="chevron-right" />
                  </button>
                ) : section === 'Audit log' ? (
                  <select
                    aria-label="Filter by decision"
                    value={filter}
                    onChange={(e) => setFilter(e.target.value)}
                  >
                    {['All', ...Array.from(new Set(log.map((e) => e.status)))].map((v) => (
                      <option key={v}>{v}</option>
                    ))}
                  </select>
                ) : (
                  <span>{pending ? '1 pending' : 'No pending requests'}</span>
                )}
              </div>
              <div
                ref={activity}
                className={s.rows}
                data-scroll={overview}
                role="region"
                aria-label={overview ? 'Scenario steps' : 'History'}
                tabIndex={0}
              >
                <div className={s.row}>
                  <span>{overview ? 'Step' : 'Event'}</span>
                  <span>{overview ? 'Action' : 'Request'}</span>
                  <span>Decision</span>
                </div>
                {rows.map(({step, i, event}) => {
                  const result = event?.status ?? 'Ready';
                  const active = overview ? index === i : selection === event?.seq;
                  return (
                    <button
                      key={overview ? i : event?.seq}
                      className={s.row}
                      aria-current={active ? 'step' : undefined}
                      onClick={() => {
                        choose(i, event);
                        if (section === 'Approvals' && event?.seq === pending?.seq) change('Playground');
                      }}
                    >
                      <span>{String(overview ? i + 1 : event?.seq).padStart(2, '0')}</span>
                      <span>{event?.action.title ?? step.title}</span>
                      <span className={s[tones[result]]}>
                        <Icon name={icons[result]} />
                        {result}
                      </span>
                      <Icon name="chevron-right" />
                    </button>
                  );
                })}
                {!rows.length && (
                  <p>
                    {section === 'Approvals'
                      ? 'Requests that require review will appear here.'
                      : 'Run a request to start the audit log.'}
                  </p>
                )}
              </div>
            </section>
            <section className={s.panel}>
              <div className={s.line}>
                <h2>{isPending ? 'Pending approval' : entry ? 'Selected result' : 'Try an action'}</h2>
                <small>
                  Step {index + 1} / {steps.length}
                </small>
              </div>
              <div className={s.step} aria-live="polite">
                <h3>{action.title}</h3>
                <p>{entry?.detail ?? action.hint}</p>
                {entry ? (
                  <>
                    <strong className={s[tones[status]]}>
                      <Icon name={icons[status]} />
                      {status}
                    </strong>
                    {isPending && <Review action={action} />}
                    {entry.status === 'Pending' && !isPending && (
                      <p>This request has already been reviewed.</p>
                    )}
                  </>
                ) : (
                  <Editor
                    key={generation + '-' + index}
                    {...{agents, draft}}
                    update={(v) => {
                      setPlaying(false);
                      setDraft(v);
                    }}
                  />
                )}
              </div>
              <div className={s.actions}>
                {isPending ? (
                  <>
                    <button className={s.reject} onClick={() => run(index, action, 'deny')}>
                      Deny
                    </button>
                    <button className={s.primary} onClick={() => run(index, action, 'approve')}>
                      Approve
                    </button>
                  </>
                ) : busy ? (
                  <button
                    onClick={() => {
                      choose(pending!.step, pending);
                      change('Playground');
                    }}
                  >
                    Review pending request
                  </button>
                ) : !overview ? (
                  <button onClick={() => change('Playground')}>Back to Playground</button>
                ) : entry ? (
                  <>
                    <button
                      onClick={() => {
                        choose(index);
                        setDraft(entry.action);
                      }}
                    >
                      Try again
                    </button>
                    {finished ? (
                      <button onClick={reset}>Start over</button>
                    ) : (
                      <button className={s.primary} onClick={() => choose(index + 1)}>
                        Next step <Icon name="arrow-right" />
                      </button>
                    )}
                  </>
                ) : (
                  <>
                    <button onClick={() => change('Policies')}>Edit limits</button>
                    <button className={s.primary} disabled={invalidDraft} onClick={() => run(index, draft)}>
                      {draft.kind === 'draft'
                        ? 'Save draft'
                        : draft.kind === 'incident'
                          ? 'Activate'
                          : draft.kind === 'retry'
                            ? 'Retry'
                            : 'Execute'}
                      <Icon name="arrow-right" />
                    </button>
                  </>
                )}
              </div>
            </section>
          </div>
          <section className={s.panel} aria-label="Decision inspector">
            <div className={s.tabs}>
              {panels.map((name) => (
                <button
                  key={name}
                  aria-pressed={panel === name}
                  onClick={() => {
                    setPlaying(false);
                    setPanel(name);
                  }}
                >
                  {name}
                </button>
              ))}
            </div>
            <Inspector {...{scenario, panel, action, entry, provider, session}} grant={currentGrant} />
          </section>
        </>
      )}
      <dialog ref={dialog} className={s.dialog} aria-label={info}>
        <div className={s.line}>
          <h2>{info}</h2>
          <button onClick={() => dialog.current?.close()}>Close</button>
        </div>
        <p>
          {info === 'Wallet owner'
            ? `${scenario.owner} decides what each agent can do and which requests need approval.`
            : info === 'Provider scope'
              ? `These grants control what agents can do in ${scope}.`
              : info === 'Agent grants'
                ? `Each grant lets the ${action.agent.toLowerCase()} use one operation within the limits shown here.`
                : info === 'Lock details'
                  ? 'Signet checks the grant limits and the owner’s policies before it contacts a provider.'
                  : 'All four scenarios run in your browser. We check the support and coding scenarios against recorded Signet decisions. The security team and executive assistant illustrate how other integrations could work.'}
        </p>
        {scenario.grants
          .filter((g) => !scope || g.provider === scope)
          .filter((g) => info !== 'Agent grants' || g.agent === action.agent)
          .map((g) => (
            <GrantSummary key={grantKey(g)} grant={g} usage={usageFor(session, g)} settings={settings} />
          ))}
      </dialog>
    </>
  );
}
function Review({action}: {action: Action}) {
  return (
    <dl className={s.review}>
      <dt>Agent</dt>
      <dd>{action.agent}</dd>
      {Object.entries(action.args).map(([key, v]) => (
        <React.Fragment key={key}>
          <dt>{key === 'amount_cents' ? 'Amount' : key}</dt>
          <dd>{key === 'amount_cents' ? usd(Number(v)) : String(v)}</dd>
        </React.Fragment>
      ))}
    </dl>
  );
}
function Editor({agents, draft, update}: {agents: string[]; draft: Action; update: (a: Action) => void}) {
  const keys = draft.op === refund ? ['amount_cents'] : Object.keys(draft.args);
  function edit(k: string, value: string) {
    const numeric = typeof draft.args[k] === 'number';
    const args = {...draft.args, [k]: k === 'amount_cents' ? amount(value) : numeric ? Number(value) : value};
    update({...draft, args, title: k === 'amount_cents' ? 'Refund ' + usd(Number(args[k])) : draft.title});
  }
  if (draft.kind === 'retry' || draft.kind === 'incident') return null;
  return (
    <div className={s.form}>
      {agents.length > 1 && (
        <label>
          Agent
          <select
            aria-label="Agent"
            value={draft.agent}
            onChange={(e) => update({...draft, agent: e.target.value})}
          >
            {agents.map((agent) => (
              <option key={agent}>{agent}</option>
            ))}
          </select>
        </label>
      )}
      {keys.map((k) => {
        const name = k === 'amount_cents' ? 'Refund amount (USD)' : k[0].toUpperCase() + k.slice(1);
        const value = draft.args[k];
        return (
          <label key={k}>
            {name}
            {k === 'body' || k === 'text' ? (
              <textarea rows={2} value={value} onChange={(e) => edit(k, e.target.value)} />
            ) : k === 'amount_cents' ? (
              <input
                type="number"
                min="0.01"
                step="0.01"
                defaultValue={Number(value) / 100}
                onChange={(e) => edit(k, e.target.value)}
              />
            ) : (
              <input
                type={typeof value === 'number' ? 'number' : 'text'}
                value={value}
                onChange={(e) => edit(k, e.target.value)}
              />
            )}
          </label>
        );
      })}
      {invalid(draft) && (
        <small className={s.deny}>
          Enter valid values in every field. Use positive amounts with up to two decimal places.
        </small>
      )}
    </div>
  );
}
function Flow({
  scenario,
  session,
  action,
  entry,
  provider,
  show,
}: {
  scenario: Scenario;
  session: Session;
  action: Action;
  entry?: Entry;
  provider: string;
  show: (title: string, target?: string) => void;
}) {
  const base = '/media/';
  const status = entry?.status ?? 'Ready';
  const tone = tones[status];
  const owner = !!entry?.review || status === 'Pending' || status === 'Updated';
  const grant = grantFor(scenario, action);
  const settings = entry?.settings ?? session.settings;
  const usage = entry?.usage ?? (grant ? usageFor(session, grant) : {calls: 0, spent: 0});
  const used = grant
    ? grant.op === refund
      ? usd(usage.spent) + ' of ' + usd(settings.budget)
      : usage.calls + ' of ' + Math.min(settings.limit, grant.limit) + ' calls'
    : 'No grant';
  const local = action.kind === 'draft';
  const providerCalled = !!entry?.mock;
  const inbound = !!entry && !entry.review && !local && status !== 'Updated';
  const cached = status === 'Cached';
  const key = entry?.seq ?? 0;
  const members = Array.from(new Set(scenario.grants.map((g) => g.agent)));
  const providers = Array.from(new Set(scenario.grants.map((g) => g.provider)));
  const routes = providers.map((name, i) => {
    const y = ((i + 0.5) * 100) / providers.length;
    return {name, path: 'M0 50 C50 50 50 ' + y + ' 100 ' + y};
  });
  const activeRoute = providerCalled && routes.find((r) => r.name === provider);
  return (
    <section className={s.map} aria-label="Authorization flow" data-tone={tone === 'deny' ? 'bad' : tone}>
      <div className={s.line}>
        <h2>Authorization flow</h2>
        <button onClick={() => show('Lock details')}>
          Lock details <Icon name="arrow-up-right" />
        </button>
      </div>
      <div className={s.scene} data-multi={providers.length > 1}>
        <div className={s.governance} data-active={owner}>
          <button className={s.owner} onClick={() => show('Wallet owner')}>
            <Icon name="shield-check" />
            {scenario.owner}
            <span>Wallet owner</span>
            <Icon name="chevron-right" />
          </button>
          <div key={key} className={s.authority} data-direction={status === 'Pending' ? 'up' : 'down'}>
            <span>
              {entry?.reason === 'grant_revoked'
                ? 'Grant revoked'
                : status === 'Pending'
                  ? 'Review requested'
                  : entry?.review
                    ? status === 'Approved'
                      ? 'Approval granted'
                      : 'Review finished'
                    : settings.incident
                      ? 'Incident active'
                      : 'Grants & policies'}
            </span>
          </div>
        </div>
        <button className={s.node} onClick={() => show('Agent grants')}>
          <b>
            <Icon name={action.op === refund ? 'headset' : 'bot'} />
          </b>
          <span>
            {action.agent}
            {action.op === refund && <small>External vendor</small>}
            <small>{local ? 'Local draft' : used}</small>
          </span>
          <Icon name="chevron-right" />
        </button>
        <div
          key={'request' + key}
          className={s.route}
          data-active={inbound}
          data-blocked={status === 'Denied'}
          data-direction={cached ? 'back' : 'forward'}
        >
          <span>
            {local
              ? 'Draft only'
              : cached
                ? 'Receipt'
                : status === 'Updated'
                  ? ''
                  : entry?.reason === 'grant_revoked'
                    ? 'Blocked'
                    : entry?.review
                      ? 'Reviewed request'
                      : 'Request'}
          </span>
          {inbound && <i />}
        </div>
        <button className={s.lock} aria-label="Signet lock" onClick={() => show('Lock details')}>
          <img src={base + 'lock.svg'} alt="" />
        </button>
        {providers.length > 1 ? (
          <>
            <svg
              className={s.branches}
              viewBox="0 0 100 100"
              preserveAspectRatio="none"
              aria-hidden="true"
              data-output="true"
              data-active={providerCalled}
            >
              {routes.map(({name, path}) => (
                <path key={name} d={path} vectorEffect="non-scaling-stroke" />
              ))}
              {activeRoute && (
                <g key={key} data-destination={provider}>
                  <path d={activeRoute.path} vectorEffect="non-scaling-stroke" />
                  <path d={activeRoute.path} pathLength="100" className={s.pulse} />
                </g>
              )}
            </svg>
            <div className={s.endpoints}>
              {providers.map((name) => {
                const target = !local && name === provider;
                const called = target && providerCalled;
                return (
                  <button
                    key={name}
                    className={s.node}
                    onClick={() => show('Provider scope', name)}
                    data-provider={called ? 'called' : target ? 'ready' : 'idle'}
                  >
                    <Icon name={called ? 'circle-check' : 'server'} />
                    <span>{name}</span>
                    {target && <small>{called ? 'Executed' : entry ? 'No call' : 'Target'}</small>}
                  </button>
                );
              })}
            </div>
          </>
        ) : (
          <>
            <div
              key={'provider' + key}
              className={s.route}
              data-active={providerCalled}
              data-direction="forward"
              data-output="true"
            >
              <span>{providerCalled ? 'API call' : ''}</span>
              {providerCalled && <i />}
            </div>
            <button
              className={s.node}
              data-provider={providerCalled ? 'called' : entry ? 'idle' : 'ready'}
              onClick={() => show('Provider scope', provider)}
            >
              {provider === 'Stripe' ? (
                <img src={base + 'stripe.svg'} alt="" />
              ) : (
                <b>
                  <Icon name="server" />
                </b>
              )}
              <span>
                {provider}
                <small>{providerCalled ? 'Executed' : entry ? 'No call' : 'Ready'}</small>
              </span>
              <Icon name="chevron-right" />
            </button>
          </>
        )}
        <div className={s.flowStatus} role="status">
          <strong>Signet lock{provider === 'Stripe' && <small>Stripe key sealed</small>}</strong>
          <span>
            <Icon name={icons[status]} />
            {status === 'Pending' ? 'Awaiting approval' : status === 'Ready' ? 'Ready to test' : status}
          </span>
        </div>
      </div>
      {members.length > 1 && (
        <div className={s.roster}>
          {members.map((m) => (
            <b key={m} data-active={m === action.agent}>
              {m}
            </b>
          ))}
        </div>
      )}
    </section>
  );
}

function GrantSummary({
  grant,
  usage,
  settings,
}: {
  grant: Grant;
  usage: {calls: number; spent: number};
  settings: Settings;
}) {
  return (
    <div className={s.grant}>
      <h4>
        {grant.agent} · {grant.provider}
      </h4>
      <p>
        {grant.op} ·{' '}
        {Object.entries(grant.scope)
          .map(([k, v]) => k + ' = ' + v)
          .join(' · ')}
      </p>
      <p>
        {settings.revoked.includes(grantKey(grant)) ? 'Revoked · ' : ''}Calls used {usage.calls} /{' '}
        {Math.min(grant.limit, settings.limit)}
      </p>
      {grant.op === refund && (
        <>
          <p>
            Budget used {usd(usage.spent)} / {usd(settings.budget)}
          </p>
          <progress aria-label="Budget used" max={settings.budget} value={usage.spent} />
        </>
      )}
    </div>
  );
}
function Policies({
  settings,
  scenario,
  session,
  update,
  onRevoke,
}: {
  settings: Settings;
  scenario: Scenario;
  session: Session;
  update: (s: Settings) => void;
  onRevoke: (grant: Grant) => void;
}) {
  const dollars = scenario.grants.some((g) => g.op === refund);
  const [budget, setBudget] = useState(String(settings.budget / 100));
  const [threshold, setThreshold] = useState(String(settings.threshold / 100));
  const valid =
    amount(budget) > 0 &&
    amount(budget) >= usageFor(session, scenario.grants[0]).spent &&
    (amount(threshold) > 0 || threshold === '0');
  return (
    <div className={s.lower}>
      <section className={s.panel}>
        <div className={s.body}>
          <h2>Owner controls</h2>
          <p>Changes also apply to requests waiting for approval. Past decisions stay in the audit log.</p>
          <div className={s.form}>
            {dollars && (
              <>
                <label>
                  Refund budget (USD)
                  <input
                    type="number"
                    min="0.01"
                    step="0.01"
                    value={budget}
                    onChange={(e) => setBudget(e.target.value)}
                  />
                </label>
                <label>
                  Require review above (USD)
                  <input
                    type="number"
                    min="0"
                    step="0.01"
                    value={threshold}
                    onChange={(e) => setThreshold(e.target.value)}
                  />
                </label>
                {!valid && (
                  <small className={s.deny}>
                    Enter a positive budget that covers all refunds so far. The review threshold can be zero.
                  </small>
                )}
                <button
                  className={s.secondary}
                  disabled={
                    !valid || (amount(budget) === settings.budget && amount(threshold) === settings.threshold)
                  }
                  onClick={() => update({...settings, budget: amount(budget), threshold: amount(threshold)})}
                >
                  Apply amounts
                </button>
                <p>
                  Current budget {usd(settings.budget)} · Review above {usd(settings.threshold)}
                </p>
              </>
            )}
            <label>
              Maximum calls per grant
              <select
                value={settings.limit}
                onChange={(e) => update({...settings, limit: Number(e.target.value)})}
              >
                {[1, 2, 3, 4, 5].map((n) => (
                  <option key={n} value={n}>
                    {n} {n === 1 ? 'call' : 'calls'}
                  </option>
                ))}
              </select>
            </label>
            {scenario.grants.some((g) => g.review === 'write_needs_approval') && (
              <label className={s.check}>
                <input
                  type="checkbox"
                  checked={settings.reviewWrites}
                  onChange={(e) => update({...settings, reviewWrites: e.target.checked})}
                />
                Review GitHub comments and Slack messages
              </label>
            )}
            <label className={s.check}>
              <input
                type="checkbox"
                checked={settings.incident}
                onChange={(e) => update({...settings, incident: e.target.checked})}
              />
              Incident switch · pause new writes
            </label>
            {scenario.grants.some((g) => g.review === 'email_review') && (
              <p>Morgan reviews each email before it goes out.</p>
            )}
            {scenario.grants.some((g) => g.review === 'merge_review') && (
              <p>Jordan must approve each merge into main.</p>
            )}
          </div>
        </div>
      </section>
      <section className={s.panel}>
        <div className={s.body}>
          <h2>Agent grants</h2>
          <p>
            The incident switch pauses writes until you turn it off. Revoking a grant permanently ends access
            through it and rejects its pending requests. Reset starts the scenario with fresh grants.
          </p>
          {scenario.grants.map((g) => {
            const k = grantKey(g);
            const revoked = settings.revoked.includes(k);
            return (
              <div className={s.permission} key={k}>
                <GrantSummary grant={g} usage={usageFor(session, g)} settings={settings} />
                <button
                  className={s.secondary}
                  disabled={revoked}
                  aria-label={(revoked ? 'Revoked ' : 'Revoke ') + g.op}
                  onClick={() => onRevoke(g)}
                >
                  {revoked ? 'Revoked' : 'Revoke'}
                </button>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
const pretty = (value: unknown) => JSON.stringify(value, null, 2);
function Inspector({
  scenario,
  panel,
  action,
  entry,
  grant,
  session,
  provider,
}: {
  scenario: Scenario;
  panel: Panel;
  action: Action;
  entry?: Entry;
  grant?: Grant;
  session: Session;
  provider: string;
}) {
  const settings = entry?.settings ?? session.settings;
  const usage = entry?.usage ?? (grant && usageFor(session, grant));
  const local = action.kind === 'draft' || action.kind === 'incident';
  const wire = exchange(scenario, session, action, entry);
  const receipt = entry?.cached ? session.log[entry.cached - 1].mock?.output : undefined;

  return (
    <div className={s.body}>
      {panel === 'Decision' && (
        <div className={s.split}>
          <div>
            <h3 className={s[tones[entry?.status ?? 'Ready']]}>{entry?.status ?? 'Before execution'}</h3>
            <p>
              {entry?.detail ??
                (local
                  ? action.hint
                  : 'Run the request to see whether the grant covers it and how much of the limit remains.')}
            </p>
            {entry && (
              <code>
                {entry.requestId} · {entry.reason}
              </code>
            )}
          </div>
          {local ? (
            <p>
              {action.kind === 'draft'
                ? 'Drafting takes place inside the assistant. Sending requires a separate grant.'
                : 'The incident switch applies to every refund request.'}
            </p>
          ) : grant && usage ? (
            <GrantSummary grant={grant} usage={usage} settings={settings} />
          ) : (
            <p>
              This agent has no grant for {provider} · {action.op}.
            </p>
          )}
        </div>
      )}
      {panel === 'Cedar' && (
        <>
          {local || action.kind === 'retry' ? (
            <p>
              {action.kind === 'draft'
                ? 'The assistant saves the draft locally. Select the send step to see the email policy.'
                : action.kind === 'retry'
                  ? 'A retry looks for the original receipt without authorizing another refund.'
                  : 'The incident switch pauses refunds. Select a refund to see the rule.'}
            </p>
          ) : !grant ? (
            <p>
              {action.agent} has no grant for {action.op}. Only the wallet owner can grant that permission.
            </p>
          ) : (
            <>
              {grant.review === 'write_needs_approval' && !settings.reviewWrites && (
                <p>The agent can post to approved destinations without asking Alex.</p>
              )}
              {examples(grant, settings).map((rule) => (
                <section key={rule.id} className={s.policyExample}>
                  <div>
                    <h3>{rule.title}</h3>
                    <p>{rule.explanation}</p>
                  </div>
                  <div>
                    <small>{rule.id}@1</small>
                    <pre>{rule.source}</pre>
                  </div>
                </section>
              ))}
            </>
          )}
        </>
      )}
      {panel === 'A2A request' && (
        <>
          <p className={s.explainer}>
            {wire.request
              ? 'The target DID identifies the wallet. The key ID identifies the agent. The message body contains the operation and its arguments.'
              : 'This step runs without an agent request.'}
          </p>
          {wire.request && (
            <>
              <h3>
                {entry?.review
                  ? 'Original request before owner review'
                  : entry
                    ? 'SendMessage'
                    : 'Request preview'}
              </h3>
              <h4>HTTP headers</h4>
              <pre>{pretty(wire.request.headers)}</pre>
              <h4>JSON-RPC body</h4>
              <pre>{pretty(wire.request.body)}</pre>
            </>
          )}
        </>
      )}
      {panel === 'Response' && (
        <>
          <p className={s.explainer}>
            {action.kind === 'draft'
              ? 'Saving a draft leaves it with the assistant.'
              : !wire.response
                ? entry
                  ? 'The wallet has no receipt for this request.'
                  : 'Run this step to see the wallet’s reply.'
                : action.kind === 'incident'
                  ? 'The wallet now carries the incident label. Refunds are paused.'
                  : entry?.review
                    ? 'The wallet updated the original task. Its ID stays the same after review.'
                    : entry?.status === 'Pending'
                      ? 'The agent gets a task ID while the wallet waits for the owner’s decision.'
                      : entry?.status === 'Denied'
                        ? 'The agent gets a policy error. Open Decision for the reason.'
                        : 'The agent receives the result in the task’s artifacts. Use the task ID to find it in Events.'}
          </p>
          {wire.response && (
            <>
              <h3>HTTP {wire.response.status}</h3>
              <pre>{pretty(wire.response.body)}</pre>
            </>
          )}
        </>
      )}
      {panel === 'Provider' && (
        <>
          <p className={s.explainer}>
            {entry?.mock
              ? `Signet filters the reply from ${provider} before passing it to the agent.`
              : receipt
                ? 'The wallet returned a cached receipt without calling Stripe again.'
                : action.kind === 'draft'
                  ? 'Gmail receives the message only after Morgan approves it.'
                  : action.kind === 'incident'
                    ? 'The switch changes the wallet’s rules without contacting Stripe.'
                    : entry?.status === 'Pending'
                      ? `The wallet is waiting for ${scenario.owner}’s approval before contacting ${provider}.`
                      : entry
                        ? `The wallet stopped the request before it reached ${provider}.`
                        : `Run the request to see what ${provider} returns if the wallet allows it.`}
          </p>
          {entry?.mock && (
            <div className={s.split}>
              <div>
                <h4>What {provider} returned</h4>
                <pre>{pretty(entry.mock.raw)}</pre>
              </div>
              <div>
                <h4>What the agent received</h4>
                <pre>{pretty(entry.mock.output)}</pre>
              </div>
            </div>
          )}
          {receipt && <pre>{pretty(receipt)}</pre>}
        </>
      )}
      {panel === 'Events' && (
        <>
          {wire.events.length > 0 && (
            <p className={s.explainer}>
              Open an event to see who acted and when. The request ID links the events for this step.
            </p>
          )}
          {wire.events.length > 0 ? (
            wire.events.map((event, i) => (
              <details key={String(entry?.seq) + '-' + i} open={i === wire.events.length - 1}>
                <summary>
                  {event.event_type} · {event.outcome}
                </summary>
                <pre>{pretty(event)}</pre>
              </details>
            ))
          ) : (
            <p>{entry ? 'This step didn’t send an agent request.' : 'Run a request to see its events.'}</p>
          )}
        </>
      )}
    </div>
  );
}
