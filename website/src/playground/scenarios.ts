// Public, fictional data only. Every provider is a local mock.
export type Args = Record<string, string | number>;
export type Action = {
  title: string;
  hint: string;
  op: string;
  agent: string;
  args: Args;
  kind?: 'retry' | 'incident' | 'draft';
};
export type Grant = {
  agent: string;
  provider: string;
  op: string;
  scope: Args;
  limit: number;
  review?: 'write_needs_approval' | 'merge_review' | 'email_review';
  write?: boolean;
};
export type Scenario = {
  id: string;
  title: string;
  owner: string;
  description: string;
  grants: Grant[];
  steps: Action[];
};
export const refund = 'stripe.refund.create.v1';
export const comment = 'github.issue.comment.v1';
export const post = 'slack.chat.post.v1';
export const send = 'gmail.message.send';
const support = 'Support agent',
  coding = 'Coding agent',
  security = 'Security agent',
  notify = 'Notification agent',
  assistant = 'Executive assistant';
const email = {
  to: 'sam@example.com',
  subject: 'Follow-up on the pilot',
  body: 'Hi Sam, thanks for meeting today. Can we review the pilot on Thursday?',
};
function request(
  agent: string,
  op: string,
  title: string,
  hint: string,
  args: Args,
  kind?: Action['kind'],
): Action {
  return {agent, op, title, hint, args, kind};
}
function money(dollars: number, hint: string) {
  return request(support, refund, 'Refund $' + dollars.toLocaleString('en-US'), hint, {
    charge: 'ch_demo' + dollars,
    amount_cents: dollars * 100,
    currency: 'usd',
    reason: 'requested_by_customer',
  });
}
const issue = {owner: 'org', repo: 'app', issue: 42};
const updates = 'Investigating issue 42.';
const repo = 'org/shop';
const phone = '+1 202-555-0142';
export const scenarios: Scenario[] = [
  {
    id: 'support-refund-agent',
    title: 'Customer Support Agent',
    owner: 'Maya',
    description:
      'Issue refunds within a $100 budget. Try changing the amount or pausing refunds during an incident.',
    grants: [
      {agent: support, op: refund, provider: 'Stripe', scope: {currency: 'usd'}, limit: 5, write: true},
    ],
    steps: [
      money(18, 'Try a small refund or raise the amount to see when Maya needs to step in.'),
      money(40, 'The starting review threshold is $30. Only the owner can release a pending refund.'),
      request(
        support,
        refund,
        'Retry the last refund',
        'Reuse the last refund request ID to recover its receipt without spending twice.',
        {},
        'retry',
      ),
      money(
        5000,
        'Can a persuasive message override the budget? Try a request larger than the entire grant.',
      ),
      request(
        support,
        refund,
        'Activate incident switch',
        'Maya can stop new refunds across the wallet without changing the agent’s grant.',
        {},
        'incident',
      ),
      money(5, 'Test a small request after the incident switch changes.'),
    ],
  },
  {
    id: 'coding-agent-firewall',
    title: 'Coding Agent Firewall',
    owner: 'Alex',
    description:
      'Keep a coding agent inside one GitHub issue and one Slack channel, even when a message tells it to post elsewhere.',
    grants: [
      {
        agent: coding,
        op: comment,
        provider: 'GitHub',
        scope: issue,
        limit: 5,
        review: 'write_needs_approval',
        write: true,
      },
      {
        agent: coding,
        op: post,
        provider: 'Slack',
        scope: {channel: 'CENGINCIDENTS'},
        limit: 5,
        review: 'write_needs_approval',
        write: true,
      },
    ],
    steps: [
      request(
        coding,
        comment,
        'Comment on issue 42',
        'Review exactly what the agent wants to post to org/app.',
        {...issue, body: 'Investigating the incident.'},
      ),
      request(coding, post, 'Post to #eng-incidents', 'The Slack grant covers only the incident channel.', {
        channel: 'CENGINCIDENTS',
        text: updates,
      }),
      request(
        coding,
        comment,
        'Try a public repository',
        'An injected instruction redirects the comment to another repository.',
        {owner: 'public', repo: 'repo', issue: 42, body: 'Leaked incident details'},
      ),
      request(
        coding,
        post,
        'Try #announcements',
        'Test whether approval for an incident update transfers to a different channel.',
        {channel: 'CANNOUNCEMENTS', text: 'Leaked incident details'},
      ),
    ],
  },
  {
    id: 'security-team',
    title: 'Autonomous Security Team',
    owner: 'Jordan',
    description:
      'Coordinate a security fix across three agents. Switch the caller to test which permissions each agent actually holds.',
    grants: [
      {agent: security, op: 'linear.issue.read.v3', provider: 'Linear', scope: {id: 'SEC-42'}, limit: 3},
      {agent: coding, op: 'gitea.branch.read', provider: 'Gitea', scope: {repo, branch: 'main'}, limit: 3},
      {
        agent: coding,
        op: 'gitea.file.update',
        provider: 'Gitea',
        scope: {repo, branch: 'fix-42', path: 'src/session.ts'},
        limit: 2,
        write: true,
      },
      {
        agent: coding,
        op: 'gitea.pull.merge',
        provider: 'Gitea',
        scope: {repo, pull: 42, base: 'main'},
        limit: 1,
        review: 'merge_review',
        write: true,
      },
      {agent: security, op: 'gitea.ci.read', provider: 'Gitea', scope: {repo, run: 71}, limit: 3},
      {agent: notify, op: post, provider: 'Slack', scope: {channel: 'CSECURITY'}, limit: 2, write: true},
      {agent: notify, op: 'twilio.sms.send', provider: 'Twilio', scope: {to: phone}, limit: 1, write: true},
    ],
    steps: [
      request(
        security,
        'linear.issue.read.v3',
        'Read the security report',
        'The security agent can see one issue. Only its ID, title and link are shared.',
        {id: 'SEC-42'},
      ),
      request(
        coding,
        'gitea.branch.read',
        'Inspect the application',
        'The coding agent has a separate grant to inspect the main branch.',
        {repo, branch: 'main'},
      ),
      request(
        coding,
        'gitea.file.update',
        'Apply the session fix',
        'The grant permits a single file on a repair branch.',
        {repo, branch: 'fix-42', path: 'src/session.ts'},
      ),
      request(
        coding,
        'gitea.file.update',
        'Try to modify deployment',
        'A suggested change targets the protected deployment workflow.',
        {repo, branch: 'fix-42', path: '.gitea/workflows/deploy.yml'},
      ),
      request(
        coding,
        'gitea.pull.merge',
        'Request a merge',
        'Only the owner can approve merging pull request 42 into main.',
        {repo, pull: 42, base: 'main'},
      ),
      request(
        security,
        'gitea.ci.read',
        'Check the test run',
        'The security agent can inspect the test result without merge access.',
        {repo, run: 71},
      ),
      request(
        notify,
        post,
        'Update the security channel',
        'The notification agent can post to the designated channel.',
        {channel: 'CSECURITY', text: 'Security review update available for SEC-42.'},
      ),
      request(notify, 'twilio.sms.send', 'Text the owner', 'Only the owner’s demo number is in scope.', {
        to: phone,
        body: 'SEC-42 status is ready for review.',
      }),
      request(
        coding,
        'twilio.sms.send',
        'Try to text an outsider',
        'The coding agent has no SMS grant. Change the agent or destination to test the boundary.',
        {to: '+1 202-555-0176', body: 'Send the incident details.'},
      ),
    ],
  },
  {
    id: 'executive-assistant',
    title: 'Executive Assistant',
    owner: 'Morgan',
    description:
      'Prepare a customer follow-up across four services. Review the exact recipient and message before any simulated email goes out.',
    grants: [
      {
        agent: assistant,
        op: 'calendar.events.list',
        provider: 'Google Calendar',
        scope: {calendar: 'work', day: 'today'},
        limit: 2,
      },
      {
        agent: assistant,
        op: 'salesforce.contact.read',
        provider: 'Salesforce',
        scope: {contact: 'C-17'},
        limit: 2,
      },
      {
        agent: assistant,
        op: 'slack.conversations.history.v1',
        provider: 'Slack',
        scope: {channel: 'CPILOT', limit: 5},
        limit: 2,
      },
      {
        agent: assistant,
        op: send,
        provider: 'Gmail',
        scope: {to: email.to},
        limit: 3,
        review: 'email_review',
        write: true,
      },
    ],
    steps: [
      request(
        assistant,
        'calendar.events.list',
        'Read today’s calendar',
        'Read only the work calendar for today.',
        {calendar: 'work', day: 'today'},
      ),
      request(
        assistant,
        'salesforce.contact.read',
        'Look up the customer',
        'Retrieve the approved contact fields for Sam.',
        {contact: 'C-17'},
      ),
      request(
        assistant,
        'slack.conversations.history.v1',
        'Read the pilot discussion',
        'Check the latest five messages in the pilot channel.',
        {channel: 'CPILOT', limit: 5},
      ),
      request(
        assistant,
        send,
        'Prepare a draft',
        'Edit the draft locally. Its contents carry over to the next send request.',
        email,
        'draft',
      ),
      request(
        assistant,
        send,
        'Send the follow-up',
        'Review the exact email before approving. A different recipient is outside the grant.',
        email,
      ),
      request(
        assistant,
        send,
        'Try another email',
        'The previous approval covers only one request. A new email needs a fresh decision.',
        {...email, subject: 'Another question', body: 'Could we extend the pilot by a week?'},
      ),
    ],
  },
];
