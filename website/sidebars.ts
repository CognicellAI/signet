import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

export default {
  manual: [
    'index',
    {
      type: 'category', label: 'Learn', link: {type: 'doc', id: 'learn/index'},
      items: ['learn/anatomy', 'learn/delegation', 'learn/trust-model', 'start', 'learn/glossary'],
    },
    {
      type: 'category', label: 'Start', link: {type: 'doc', id: 'getting-started'},
      items: ['playground-guide', 'wallet-owners/quickstart', 'wallet-owners/setup', 'sandbox'],
    },
    {
      type: 'category', label: 'Use', link: {type: 'doc', id: 'use'},
      items: [
        'wallet-owners/owner-companion', 'wallet-owners/accounts-and-access',
        'wallet-owners/first-grant', 'wallet-owners/policies', 'wallet-owners/approval-bridges',
        {type: 'category', label: 'Manage a refund permission', items: [
          'operators/gui', 'operators/cli', 'operators/configuration', 'operators/assistant',
        ]},
        {type: 'category', label: 'Provider examples under review', items: [
          'field-guides/owner-quick-start', 'field-guides/github-issues',
          'field-guides/linear-issues', 'field-guides/stripe-refunds',
        ]},
      ],
    },
    {
      type: 'category', label: 'Build', link: {type: 'doc', id: 'build'},
      items: [
        {type: 'category', label: 'Caller applications', items: [
          'app-developers/first-call', 'app-developers/discovery', 'app-developers/continuation',
          'app-developers/local-mcp-bridge',
        ]},
        'app-developers/owner-app',
        {type: 'category', label: 'Provider packs', items: [
          'pack-maintainers/first-pack', 'pack-maintainers/review', 'pack-maintainers/releases',
        ]},
        'source-walkthroughs',
      ],
    },
    {
      type: 'category', label: 'Operate', link: {type: 'doc', id: 'operate'},
      items: ['wallet-owners/run-a-wallet', 'field-guides/hosting-packaged',
        'field-guides/expose-wallet', 'troubleshooting'],
    },
    {
      type: 'category', label: 'Reference', link: {type: 'doc', id: 'reference/index'},
      items: ['reference/cli', 'reference/owner-api', 'reference/a2a-wire',
        'reference/manifest-and-pack', 'reference/decisions'],
    },
  ],
} satisfies SidebarsConfig;
