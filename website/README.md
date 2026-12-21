# Signet site

From this directory, use Node 22 and run `npm ci`, then `npm start`. Open the local URL printed by Docusaurus under `/signet/`. To preview the production artifact, run `npm run build` and `npm run serve`.

The [stakeholder map](../docs/stakeholders.md) describes who each guide serves. Edit reader-facing Markdown in `../docs/manual/`. Write each role guide for readers using an existing deployment. Keep commands that require a Signet checkout or a loopback test environment in the optional source walkthroughs. Navigation lives in `sidebars.ts`. Link between manual pages by relative Markdown filename so local previews and Pages resolve the same links. Import individual diagrams from `../docs/architecture/`.

The theme follows the CognicellAI website style guide. Its graphite palette, system sans-serif stack and cyan, violet and electric blue accents are defined in `src/css/manual.css`. The header and favicon share the CognicellAI mark in `static/img/`.

In repository Settings → Pages, select **GitHub Actions**. The Signet workflow builds pull requests and deploys `website/build` from `main`. Run the workflow manually on `main` to redeploy. The public project URL is `https://cognicellai.github.io/signet/`. Only manual content and imported assets belong in the public artifact.

## Playground

The static simulator in `src/playground/` keeps each scenario in memory. Only UI assets belong under `static/playground/`. Never import native fixtures into the site.

Run these checks from `website/` after installing dependencies.

```sh
npm run typecheck:playground
node tests/playground-conformance.cjs
npm run build
npx playwright install chromium
node tests/playground-browser.cjs
```

The conformance suite compares refund and coding behavior with native wallet recordings in `tests/fixtures/playground/` at the repository root. Retired S3 cases exercise shared grant checks. Security team and executive assistant workflows have separate behavioral tests. Their illustrative integrations are simulations.

From the repository root, install Python jsonschema and verify the recordings with the native verifier.

```sh
cargo build --locked --example verify_playground_trace --bin signet
sh website/tests/playground-fixtures.sh
```

Only to replace the evidence, run `cargo test --locked --test wallet record_playground -- --ignored --nocapture` with disposable credentials and loopback mocks, then repeat verification. Compare behavior and signature validity across recordings. Timestamps and identifiers change on regeneration.
