# Signet site

From this directory, use Node 22 and run `npm ci`, then `npm start`. Open the local URL printed by Docusaurus under `/signet/`. To preview the production artifact, run `npm run build` and `npm run serve`.

The [stakeholder map](../docs/stakeholders.md) describes who each guide serves. Edit reader-facing Markdown in `../docs/manual/`. Write each role guide for readers using an existing deployment. Keep commands that require a Signet checkout or a loopback test environment in the optional source walkthroughs. Navigation lives in `sidebars.ts`. Link between manual pages by relative Markdown filename so local previews and Pages resolve the same links. Import individual diagrams from `../docs/architecture/`.

The theme follows the CognicellAI website style guide. Its graphite palette, system sans-serif stack and cyan, violet and electric blue accents are defined in `src/css/manual.css`. The header and favicon share the CognicellAI mark in `static/img/`.

In repository Settings → Pages, select **GitHub Actions**. The Signet workflow builds pull requests and deploys `website/build` from `main`. Run the workflow manually on `main` to redeploy. The public project URL is `https://cognicellai.github.io/signet/`. Only manual content and imported assets belong in the public artifact.

The playground displays locally recorded native Signet exchanges for FinBrief (S3), support refunds, the coding agent, and OPA contextual policy guardrails from `static/playground/scenarios/`. Every page is explicitly labeled as a recording: it cannot make a new request, grant authority, or contact a wallet. `python3 scripts/verify-cartridges.py` validates each cartridge's metadata and checks the bundled trace's declared outcomes, content digests, RFC 9421 signatures and demo pack manifests via the `verify_playground_trace` example. Traces are recorded artifacts — signatures, timestamps and identifiers differ between recordings by design, so verification compares behavior and cryptographic validity, never trace bytes.

After building the site, run `node tests/playground-browser.cjs` to check the recorded walkthrough at desktop and mobile widths, and `npm run typecheck:playground` to type-check the playground TSX components.
