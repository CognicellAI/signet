import type {Config} from '@docusaurus/types';
import type {Options} from '@docusaurus/preset-classic';

export default {
  title: 'Signet',
  favicon: 'img/cognicellai-logo.svg',
  tagline: 'Use a wallet, integrate an agent, or maintain a connector pack.',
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
        {type: 'doc', docId: 'start', label: 'Start here', position: 'left'},
        {type: 'doc', docId: 'reference/index', label: 'Reference', position: 'left'},
        {type: 'doc', docId: 'troubleshooting', label: 'Troubleshooting', position: 'left'},
      ],
    },
    footer: {copyright: 'Signet'},
  },
} satisfies Config;
