# Signet technical manual

Use the [Signet documentation voice guide](../docs/documentation-voice.md) when writing or reviewing manual pages.

From this directory, use Node 22 and run `npm ci`, then `npm start`. Open the local URL printed by Docusaurus under `/signet/`. To preview the production artifact, run `npm run build` and `npm run serve`.

The [stakeholder map](../docs/stakeholders.md) describes who each guide serves. Edit reader-facing Markdown in `../docs/manual/`. Write each role guide for readers using an existing deployment. Keep commands that require a Signet checkout or a loopback test environment in the optional source walkthroughs. Navigation lives in `sidebars.ts`. Link between manual pages by relative Markdown filename so local previews and Pages resolve the same links. Import individual diagrams from `../docs/architecture/`.

The theme follows the CognicellAI website style guide. Its graphite palette, system sans-serif stack and cyan, violet and electric blue accents are defined in `src/css/manual.css`. The header and favicon share the CognicellAI mark in `static/img/`.

The `signet-docs` Vercel project builds `website/` from GitHub, with access to sources outside that directory. Pull requests get previews and pushes to `main` publish production. The separate Signet manual workflow builds redirect pages with `node pages-redirects.mjs` and deploys only those pages and direct downloads to GitHub Pages. Keep Pages enabled for old bookmarks. The legacy GitHub Pages URL is `https://cognicellai.github.io/signet/`. Only manual content and imported assets belong in the public artifact.

The [Playground](../site/README.md) ships with the product site. Keep the legacy redirect in `static/playground/index.html` in sync with the navbar and guide.

## Root-path builds

From this directory, run `SIGNET_DOCS_ROOT=1 npm run build -- --out-dir /absolute/path/to/preview/.vercel/output/static` in a clean staging directory outside the checkout. Copy `vercel.preview.json` to the staged `.vercel/output/config.json`. This produces a static Build Output API artifact with canonical URLs for `https://docs.signetlock.dev/`. The default build still uses the GitHub Pages prefix.

The preview config sets `X-Robots-Tag: noindex` and temporarily redirects incoming `/signet/` paths on the preview host. Keep it out of production. The review deployment belongs to the main site project, so never promote it. Production at [docs.signetlock.dev](https://docs.signetlock.dev/) uses the dedicated `signet-docs` Vercel project. For production, use `vercel.production.json` as `.vercel/output/config.json` alongside the reviewed static build. Verify the project and team before deploying with `vercel deploy --prebuilt --prod`. Production redirects prefixed `/signet/` paths on the docs host. Use this manual prebuilt procedure only for recovery. Normal deployments use `vercel.json`.
