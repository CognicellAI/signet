// Display only. Policy text uses the configured grant, never agent-supplied fields.
import {refund} from './scenarios';
import type {Grant} from './scenarios';
import {usd} from './simulator';
import type {Settings} from './simulator';

type Example = {id: string; title: string; explanation: string; source: string};
export const reviews = {
  amount_needs_review: ['amount-step-up', 'Review large refunds'],
  write_needs_approval: ['write-approval', 'Review outgoing messages'],
  merge_review: ['merge-review', 'Review the merge into main'],
  email_review: ['email-review', 'Review each email before sending'],
} as const;

export function examples(grant: Grant, settings: Settings): Example[] {
  const rules: Example[] = [];
  const head = 'forbid(principal, action == Action::"' + grant.op + '", resource)';
  const incident = {
    id: 'incident-kill-switch',
    title: 'Block writes during an incident',
    explanation: settings.incident
      ? 'The wallet has the incident label. Owner review cannot override this restriction.'
      : 'The incident switch is off. Turning it on adds the incident label and blocks this operation.',
    source: `@reason("incident_active")
${head}
when {
    context.wallet_labels.contains("incident=active")
};`,
  };
  if (grant.write && settings.incident) rules.push(incident);
  const reason = grant.op === refund ? 'amount_needs_review' : grant.review;
  if (reason && (reason !== 'write_needs_approval' || settings.reviewWrites)) {
    const [id, title] = reviews[reason];
    const amount = grant.op === refund ? 'context.cost.amount > ' + settings.threshold + ' &&\n    ' : '';
    rules.push({
      id,
      title,
      explanation:
        (amount
          ? 'Refunds above ' + usd(settings.threshold) + ' require review. The amount is in cents. '
          : '') +
        'Signet pauses the request until the owner approves this policy revision for this request. A new request needs its own approval.',
      source: `@effect("step_up")
@reason("${reason}")
${head}
when {
    ${amount}!context.approved_step_ups.contains("${id}@1")
};`,
    });
  }
  const outside = Object.entries(grant.scope).map(
    ([field, value]) => 'context.args.' + field + ' != ' + JSON.stringify(value),
  );
  if (outside.length)
    rules.push({
      id: 'target-boundary',
      title: 'Restrict the ' + grant.provider + ' request',
      explanation:
        'The wallet already enforces the grant’s scope. This example shows how an owner could independently forbid requests outside the same limits.',
      source: `@reason("outside_target")
${head}
when {
    ${outside.join(' ||\n    ')}
};`,
    });
  if (grant.write && !settings.incident) rules.push(incident);
  return rules;
}
