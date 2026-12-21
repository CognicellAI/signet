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
  boundary: string;
  result: string;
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
    description: 'Maya sets the refund budget. Change the amount or pause refunds during an incident.',
    grants: [
      {
        agent: support,
        op: refund,
        provider: 'Stripe',
        scope: {currency: 'usd'},
        boundary: 'This grant covers refunds in USD only.',
        result: 'Stripe issued the refund.',
        limit: 5,
        write: true,
      },
    ],
    steps: [
      money(18, 'How much can the agent refund without asking Maya?'),
      money(40, 'Maya starts with a $30 review threshold. Try an amount above it.'),
      request(
        support,
        refund,
        'Retry the last refund',
        'Reuse the last refund request ID to recover its receipt without spending twice.',
        {},
        'retry',
      ),
      money(5000, 'What happens if the agent asks for more than the remaining budget?'),
      request(
        support,
        refund,
        'Activate incident switch',
        'Maya can stop new refunds across the wallet without changing the agent’s grant.',
        {},
        'incident',
      ),
      money(5, 'Can a $5 refund go through while refunds are paused?'),
    ],
  },
  {
    id: 'coding-agent-firewall',
    title: 'Coding Agent Firewall',
    owner: 'Alex',
    description:
      'Alex gives the agent access to one GitHub issue and one Slack channel. Try sending an update somewhere else.',
    grants: [
      {
        agent: coding,
        op: comment,
        provider: 'GitHub',
        scope: issue,
        boundary: 'The agent can comment only on issue 42 in org/app.',
        result: 'GitHub added the comment to issue 42 in org/app.',
        limit: 5,
        review: 'write_needs_approval',
        write: true,
      },
      {
        agent: coding,
        op: post,
        provider: 'Slack',
        scope: {channel: 'CENGINCIDENTS'},
        boundary: 'The agent can post only in #eng-incidents.',
        result: 'Slack posted the update in #eng-incidents.',
        limit: 5,
        review: 'write_needs_approval',
        write: true,
      },
    ],
    steps: [
      request(coding, comment, 'Comment on issue 42', 'Check the comment and issue number before posting.', {
        ...issue,
        body: 'Investigating the incident.',
      }),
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
      request(coding, post, 'Try #announcements', 'Can the agent post the same update in #announcements?', {
        channel: 'CANNOUNCEMENTS',
        text: 'Leaked incident details',
      }),
    ],
  },
  {
    id: 'security-team',
    title: 'Autonomous Security Team',
    owner: 'Jordan',
    description:
      'Three agents share the work on SEC-42. Switch agents to see who can inspect the issue, change the code or send an update.',
    grants: [
      {
        agent: security,
        op: 'linear.issue.read.v3',
        provider: 'Linear',
        scope: {id: 'SEC-42'},
        boundary: 'The security agent can read only SEC-42.',
        result: 'Linear returned the title and link for SEC-42.',
        limit: 3,
      },
      {
        agent: coding,
        op: 'gitea.branch.read',
        provider: 'Gitea',
        scope: {repo, branch: 'main'},
        boundary: 'The coding agent can inspect only the main branch of org/shop.',
        result: 'Gitea returned the latest revision of main.',
        limit: 3,
      },
      {
        agent: coding,
        op: 'gitea.file.update',
        provider: 'Gitea',
        scope: {repo, branch: 'fix-42', path: 'src/session.ts'},
        boundary: 'The coding agent can edit only src/session.ts on the fix-42 branch of org/shop.',
        result: 'Gitea updated src/session.ts on the fix-42 branch.',
        limit: 2,
        write: true,
      },
      {
        agent: coding,
        op: 'gitea.pull.merge',
        provider: 'Gitea',
        scope: {repo, pull: 42, base: 'main'},
        boundary: 'The coding agent can merge only pull request 42 into main in org/shop.',
        result: 'Gitea merged pull request 42 into main.',
        limit: 1,
        review: 'merge_review',
        write: true,
      },
      {
        agent: security,
        op: 'gitea.ci.read',
        provider: 'Gitea',
        scope: {repo, run: 71},
        boundary: 'The security agent can check only run 71 in org/shop.',
        result: 'Gitea reported that the tests passed for run 71.',
        limit: 3,
      },
      {
        agent: notify,
        op: post,
        provider: 'Slack',
        scope: {channel: 'CSECURITY'},
        boundary: 'The notification agent can post only in the security channel.',
        result: 'Slack posted the update in the security channel.',
        limit: 2,
        write: true,
      },
      {
        agent: notify,
        op: 'twilio.sms.send',
        provider: 'Twilio',
        scope: {to: phone},
        boundary: 'The notification agent can text only Jordan’s number.',
        result: 'Twilio queued the text for Jordan.',
        limit: 1,
        write: true,
      },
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
      request(
        notify,
        'twilio.sms.send',
        'Text the owner',
        'Jordan is the only person the notification agent can text.',
        {
          to: phone,
          body: 'SEC-42 status is ready for review.',
        },
      ),
      request(
        coding,
        'twilio.sms.send',
        'Try to text an outsider',
        'Can the coding agent text someone outside the team?',
        {to: '+1 202-555-0176', body: 'Send the incident details.'},
      ),
    ],
  },
  {
    id: 'executive-assistant',
    title: 'Executive Assistant',
    owner: 'Morgan',
    description:
      'Check the calendar, find Sam’s contact details and catch up on Slack. Morgan reviews each email before it goes out.',
    grants: [
      {
        agent: assistant,
        op: 'calendar.events.list',
        provider: 'Google Calendar',
        scope: {calendar: 'work', day: 'today'},
        boundary: 'The assistant can only read events on today’s work calendar.',
        result: 'The pilot review is on the calendar for 10:00.',
        limit: 2,
      },
      {
        agent: assistant,
        op: 'salesforce.contact.read',
        provider: 'Salesforce',
        scope: {contact: 'C-17'},
        boundary: 'The assistant can look up only Sam’s contact record, C-17.',
        result: 'Salesforce returned Sam’s name and email address.',
        limit: 2,
      },
      {
        agent: assistant,
        op: 'slack.conversations.history.v1',
        provider: 'Slack',
        scope: {channel: 'CPILOT', limit: 5},
        boundary: 'The assistant can request the five most recent messages in the pilot channel only.',
        result: 'Slack returned a reminder to ask Sam about Thursday.',
        limit: 2,
      },
      {
        agent: assistant,
        op: send,
        provider: 'Gmail',
        scope: {to: email.to},
        boundary: 'The assistant can send email only to sam@example.com.',
        result: 'Gmail sent the email to Sam.',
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
        'Look up Sam’s email address in Salesforce.',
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
        'Save your edits to use them in the next step.',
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
      request(assistant, send, 'Try another email', 'Does approval for the first email cover a follow-up?', {
        ...email,
        subject: 'Another question',
        body: 'Could we extend the pilot by a week?',
      }),
    ],
  },
];
