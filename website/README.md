# Signet technical manual

From this directory, use Node 22 and run `npm ci`, then `npm start`. Open the local URL printed by Docusaurus under `/signet/`. To preview the production artifact, run `npm run build` and `npm run serve`.

The [stakeholder map](../docs/stakeholders.md) describes who each guide serves. Edit reader-facing Markdown in `../docs/manual/`. Write each role guide for readers using an existing deployment. Keep commands that require a Signet checkout or a loopback test environment in the optional source walkthroughs. Navigation lives in `sidebars.ts`. Link between manual pages by relative Markdown filename so local previews and Pages resolve the same links. Import individual diagrams from `../docs/architecture/`.

The theme follows the CognicellAI website style guide. Its graphite palette, system sans-serif stack and cyan, violet and electric blue accents are defined in `src/css/manual.css`. The header and favicon share the CognicellAI mark in `static/img/`.

In repository Settings → Pages, select **GitHub Actions**. The Signet workflow builds pull requests and deploys `website/build` from `main`. Run the workflow manually on `main` to redeploy. The public project URL is `https://cognicellai.github.io/signet/`. Only manual content and imported assets belong in the public artifact.

The [Playground](../site/README.md) ships with the product site. Keep the legacy redirect in `static/playground/index.html` in sync with the navbar and guide.
