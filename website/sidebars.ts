import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

export default {
  manual: [
    'index',
    'start',
    'playground-guide',
    {
      type: 'category',
      label: 'Operator tutorials',
      items: ['operators/cli', 'operators/gui', 'operators/configuration', 'operators/assistant'],
    },
    {
      type: 'category',
      label: 'Wallet owners',
      items: [
        'wallet-owners/quickstart',
        'wallet-owners/setup',
        'wallet-owners/first-grant',
        'wallet-owners/owner-companion',
        'wallet-owners/approval-bridges',
        'wallet-owners/accounts-and-access',
        'wallet-owners/policies',
        'wallet-owners/run-a-wallet',
      ],
    },
    {
      type: 'category',
      label: 'App developers',
      items: [
        'app-developers/first-call',
        'app-developers/discovery',
        'app-developers/local-mcp-bridge',
        'app-developers/continuation',
      ],
    },
    {
      type: 'category',
      label: 'Pack maintainers',
      items: [
        'pack-maintainers/first-pack',
        'pack-maintainers/review',
        'pack-maintainers/releases',
      ],
    },
    {
      type: 'category',
      label: 'Reference',
      link: {type: 'doc', id: 'reference/index'},
      items: [
        'reference/cli',
        'reference/owner-api',
        'reference/a2a-wire',
        'reference/manifest-and-pack',
      ],
    },
    'troubleshooting',
    'source-walkthroughs',
    {
      type: 'category',
      label: 'Field guides',
      items: [
        'field-guides/owner-quick-start',
        'field-guides/expose-wallet',
        'field-guides/hosting-packaged',
        'field-guides/github-issues',
        'field-guides/linear-issues',
        'field-guides/stripe-refunds',
      ],
    },
  ],
} satisfies SidebarsConfig;
