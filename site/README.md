# Signet product site

Astro builds the homepage and the React Playground as static pages. Use Node 24 from this directory.

```sh
npm ci
npm run dev
```

Open `/` and `/playground/`. The pages share a theme preference. Scenario state stays in memory until reload.

## Verify a change

```sh
npx playwright install chromium
npm test
```

The suite checks TypeScript, compares simulated decisions against native recordings in `../tests/fixtures/playground/`, builds the site and exercises both pages at desktop and phone widths. Keep recordings outside the public build. Run `npm run preview` to inspect the result.

For native verification, install Python jsonschema and run from the repository root.

```sh
cargo build --locked --example verify_playground_trace --bin signet
sh site/tests/playground-fixtures.sh
```

To replace recordings, use disposable credentials and loopback mocks with `cargo test --locked --test wallet record_playground -- --ignored --nocapture`. Repeat verification. Timestamps and identifiers change on regeneration.

## Hosting

Vercel project `signetlock` builds `site/` with the Astro preset and serves `dist/`. Branches get previews. Production follows main. No wallet, provider credentials or runtime server are required.

The dedicated Vercel project builds the [technical manual](../website/README.md) separately. GitHub Pages redirects legacy bookmarks. The manual links to [Signet Playground](https://signetlock.dev/playground/) and redirects existing bookmarks. Keep the navbar, video page, Playground guide and redirect in sync with the Astro site URL.
