import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

export default {
  manual: [
    'index', 'start',
    {type: 'category', label: 'Wallet owners', items: [
      'wallet-owners/first-grant', 'wallet-owners/accounts-and-access', 'wallet-owners/run-a-wallet',
    ]},
    {type: 'category', label: 'App developers', items: [
      'app-developers/first-call', 'app-developers/discovery', 'app-developers/continuation',
    ]},
    {type: 'category', label: 'Pack maintainers', items: [
      'pack-maintainers/first-pack', 'pack-maintainers/review', 'pack-maintainers/releases',
    ]},
    'reference/index', 'troubleshooting', 'source-walkthroughs',
  ],
} satisfies SidebarsConfig;
