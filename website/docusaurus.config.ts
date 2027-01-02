import type { Config } from '@docusaurus/types';
import type { Options } from '@docusaurus/preset-classic';

// Keep terminal examples legible in both reading modes.
const codeTheme = {
  plain: { color: '#e1e9f6', backgroundColor: '#101923' },
  styles: [
    { types: ['comment', 'prolog'], style: { color: '#a7b4c7' } },
    { types: ['string', 'attr-value'], style: { color: '#7fe5bf' } },
    { types: ['keyword', 'boolean', 'number'], style: { color: '#c6a5ff' } },
    { types: ['function', 'property', 'tag'], style: { color: '#50e3ed' } },
    { types: ['variable', 'constant'], style: { color: '#ffce88' } },
  ],
};

const docsHost = process.env.SIGNET_DOCS_ROOT === '1';

export default {
  title: 'Signet',
  favicon: 'img/cognicellai-logo.svg',
  tagline: 'Use a wallet, integrate an agent, or maintain a manifest pack.',
  url: docsHost ? 'https://docs.signetlock.dev' : 'https://cognicellai.github.io',
  baseUrl: docsHost ? '/' : '/signet/',
  trailingSlash: true,
  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',
  markdown: { hooks: { onBrokenMarkdownLinks: 'throw' } },
  plugins: [
    './src/manualSearch.cjs',
    () => ({
      name: 'signet-local-font',
      configureWebpack(config) {
        // Docusaurus serve redirects five-letter extensions like .woff2 to directories.
        const fonts = config.module?.rules?.find(
          (rule) =>
            rule &&
            typeof rule === 'object' &&
            rule.test instanceof RegExp &&
            rule.test.test('inter.woff2'),
        );
        if (fonts && typeof fonts === 'object' && Array.isArray(fonts.use)) {
          const loader = fonts.use[0];
          if (loader?.options) loader.options.limit = 65536;
        }
        return {};
      },
    }),
  ],
  presets: [
    [
      'classic',
      {
        blog: false,
        docs: { path: '../docs/manual', routeBasePath: '/', sidebarPath: './sidebars.ts' },
        theme: { customCss: './src/css/manual.css' },
      } satisfies Options,
    ],
  ],
  themeConfig: {
    prism: { theme: codeTheme, darkTheme: codeTheme },
    colorMode: { defaultMode: 'dark', respectPrefersColorScheme: false },
    navbar: {
      title: 'Signet Docs',
      logo: { alt: '', src: 'img/cognicellai-logo.svg', width: 40, height: 40 },
      items: [
        { to: '/learn/', label: 'Learn', activeBaseRegex: '/(learn|start)/' },
        {
          to: '/getting-started/',
          label: 'Start',
          activeBaseRegex:
            '/(getting-started|playground-guide|sandbox|wallet-owners/(setup|quickstart))/',
        },
        {
          to: '/use/',
          label: 'Use',
          activeBaseRegex:
            '/(use|operators|wallet-owners/(owner-companion|accounts-and-access|first-grant|policies|approval-bridges)|field-guides/(owner-quick-start|github-issues|stripe-refunds|linear-issues))/',
        },
        {
          to: '/build/',
          label: 'Build',
          activeBaseRegex: '/(build|app-developers|pack-maintainers|source-walkthroughs)/',
        },
        {
          to: '/operate/',
          label: 'Operate',
          activeBaseRegex:
            '/(operate|wallet-owners/run-a-wallet|field-guides/(hosting-packaged|expose-wallet)|troubleshooting)/',
        },
        { to: '/reference/', label: 'Reference' },
        { href: 'https://signetlock.dev', label: 'Website', position: 'right' },
        { href: 'https://github.com/CognicellAI/signet', label: 'GitHub', position: 'right' },
      ],
    },
    footer: {
      links: [
        {
          title: 'Guides',
          items: [
            { label: 'Wallet owners', to: '/wallet-owners/first-grant/' },
            { label: 'App developers', to: '/app-developers/first-call/' },
            { label: 'Pack maintainers', to: '/pack-maintainers/first-pack/' },
          ],
        },
        {
          title: 'Reference',
          items: [
            { label: 'CLI commands', to: '/reference/cli/' },
            { label: 'Owner Control API', to: '/reference/owner-api/' },
            { label: 'A2A 1.0 wire contract', to: '/reference/a2a-wire/' },
          ],
        },
        {
          title: 'Project',
          items: [
            { label: 'Playground', href: 'https://signetlock.dev/playground/' },
            { label: 'Videos', to: '/videos/' },
            { label: 'Troubleshooting', to: '/troubleshooting/' },
            { label: 'Operators', to: '/operate/' },
            { label: 'GitHub', href: 'https://github.com/CognicellAI/signet' },
            { label: 'Source walkthroughs', to: '/source-walkthroughs/' },
          ],
        },
      ],
      copyright: 'Signet · CognicellAI',
    },
  },
} satisfies Config;
