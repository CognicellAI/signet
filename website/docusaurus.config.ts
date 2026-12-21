import type {Config} from '@docusaurus/types';
import type {Options} from '@docusaurus/preset-classic';

export default {
  title: 'Signet',
  favicon: 'img/cognicellai-logo.svg',
  tagline: 'Use a wallet, integrate an agent, or maintain a manifest pack.',
  url: 'https://cognicellai.github.io',
  baseUrl: '/signet/',
  trailingSlash: true,
  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',
  markdown: {hooks: {onBrokenMarkdownLinks: 'throw'}},
  presets: [['classic', {
    blog: false,
    docs: {path: '../docs/manual', routeBasePath: '/', sidebarPath: './sidebars.ts'},
    theme: {customCss: './src/css/manual.css'},
  } satisfies Options]],
  themeConfig: {
    colorMode: {defaultMode: 'dark', respectPrefersColorScheme: false},
    navbar: {
      title: 'Signet',
      logo: {alt: '', src: 'img/cognicellai-logo.svg', width: 40, height: 40},
      items: [
        {type: 'doc', docId: 'wallet-owners/quickstart', label: 'Start here', position: 'left'},
        {href: 'https://signetlock.vercel.app/playground/', label: 'Playground', position: 'left'},
        {to: '/videos/', label: 'Videos', position: 'left'},
        {type: 'doc', docId: 'reference/index', label: 'Reference', position: 'left'},
        {type: 'doc', docId: 'troubleshooting', label: 'Troubleshooting', position: 'left'},
        {href: 'https://github.com/CognicellAI/signet', label: 'GitHub', position: 'right'},
      ],
    },
    footer: {
      links: [
        {
          title: 'Guides',
          items: [
            {label: 'Wallet owners', to: '/wallet-owners/first-grant/'},
            {label: 'App developers', to: '/app-developers/first-call/'},
            {label: 'Pack maintainers', to: '/pack-maintainers/first-pack/'},
          ],
        },
        {
          title: 'Reference',
          items: [
            {label: 'CLI commands', to: '/reference/cli/'},
            {label: 'Owner Control API', to: '/reference/owner-api/'},
            {label: 'A2A 1.0 wire contract', to: '/reference/a2a-wire/'},
          ],
        },
        {
          title: 'Project',
          items: [
            {label: 'GitHub', href: 'https://github.com/CognicellAI/signet'},
            {label: 'Source walkthroughs', to: '/source-walkthroughs/'},
          ],
        },
      ],
      copyright: 'Signet · CognicellAI',
    },
  },
} satisfies Config;
