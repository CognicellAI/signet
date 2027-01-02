// GitHub Pages serves static files, so use a browser redirect with a no-script fallback.
import {cp, mkdir, readdir, writeFile} from 'node:fs/promises';
import {dirname, join} from 'node:path';

const output = 'pages-redirects';
await mkdir(output);
for (const file of await readdir('build', {recursive: true})) {
  if (!file.endsWith('.html')) continue;
  const target = 'https://docs.signetlock.dev/' + file.replace(/(index|404)\.html$/, '');
  const path = join(output, file);
  await mkdir(dirname(path), {recursive: true});
  await writeFile(path, `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<title>Signet documentation has moved</title>
<meta name="robots" content="noindex">
<link rel="canonical" href="${target}">
<script>
  const path = location.pathname.replace(/^\\/signet(?:\\/|$)/, '').replace(/index\\.html$/, '');
  location.replace('https://docs.signetlock.dev/' + path + location.search + location.hash);
</script>
<noscript><meta http-equiv="refresh" content="0;url=${target}"></noscript>
</head><body><a href="${target}">Continue to the Signet documentation</a></body></html>
`);
}
// Preserve direct media and download requests that cannot execute HTML redirects.
for (const dir of ['videos', 'examples']) {
  await cp(join('static', dir), join(output, dir), {recursive: true});
}
