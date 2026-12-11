const {chromium} = require('@playwright/test');
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const net = require('node:net');

(async () => {
  const chosen = await new Promise((resolve, reject) => {
    const socket = net.createServer().on('error', reject);
    socket.listen(0, '127.0.0.1', () => { const value = socket.address().port; socket.close(() => resolve(value)); });
  });
  const server = spawn(process.execPath, ['node_modules/@docusaurus/core/bin/docusaurus.mjs', 'serve', '--host', '127.0.0.1', '--port', String(chosen)], {stdio: 'ignore'});
  let browser;
  try {
    const origin = `http://127.0.0.1:${chosen}`;
    for (let i = 0; ; i++) {
      try { await fetch(origin + '/signet/playground/'); break; }
      catch (error) { if (server.exitCode !== null || i === 99) throw error; await new Promise(resolve => setTimeout(resolve, 100)); }
    }
    browser = await chromium.launch({headless: true, ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH && {executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH})});
    for (const width of [1440, 390]) {
      const page = await browser.newPage({viewport: {width, height: 900}});
      const requests = [];
      page.on('request', request => requests.push(request.url()));
      await page.goto(origin + '/signet/playground/');
      await page.getByRole('heading', {name: 'Weekly Finance Close'}).waitFor();
      assert.equal(await page.getByText('LOCAL RECORDED TRACE').count(), 1);
      await page.getByRole('button', {name: '10 Tamper body'}).click();
      assert.equal(await page.getByText('HTTP 401').count(), 1);
      assert.equal(await page.getByRole('heading', {name: 'Exact request body'}).count(), 1);
      await page.getByLabel('Scenario').selectOption('support-refund-agent');
      await page.getByRole('heading', {name: 'Outsourced Support Agent'}).waitFor();
      await page.getByText('5 calls · budget 10000 cents · grant lasts up to 3600 seconds').waitFor();
      await page.getByText('Provider response and wallet output').click();
      assert.equal(await page.getByText(/decoy@example.invalid/).count(), 1);
      assert.equal(await page.getByRole('heading', {name: 'Wallet output'}).count(), 1);
      await page.getByLabel('Scenario').selectOption('coding-agent-firewall');
      await page.getByText('CENGINCIDENTS').first().waitFor();
      await page.getByRole('button', {name: 'Reject a post to #announcements'}).click();
      assert.equal(await page.getByText('HTTP 403').count(), 1);
      await page.getByLabel('Scenario').selectOption('opa-contextual-guardrails');
      await page.getByRole('heading', {name: 'OPA Policy Guardrails & Obligations'}).waitFor();
      assert.equal(await page.getByText('TRIGGERED').count(), 1);
      await page.getByRole('button', {name: 'Same call hard-denied during freeze'}).click();
      assert.equal(await page.getByText('CHANGE FREEZE ACTIVE · change_freeze=active').count(), 1);
      assert.equal(await page.getByText('HTTP 403').count(), 1);
      assert.deepEqual(await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]), [width, width]);
      assert.equal(requests.filter(url => new URL(url).origin !== origin).length, 0);
      assert.equal(requests.filter(url => /\.wasm(?:\?|$)/.test(url)).length, 0);
      await page.close();
    }
    for (const mode of ['missing', 'rejected']) {
      const fallbackPage = await browser.newPage();
      await fallbackPage.addInitScript((mode) => {
        const subtle = mode === 'missing' ? undefined : {digest: () => Promise.reject(new Error('blocked'))};
        Object.defineProperty(window.crypto, 'subtle', {value: subtle, configurable: true});
        Object.defineProperty(window, 'SharedArrayBuffer', {value: undefined, configurable: true});
      }, mode);
      await fallbackPage.goto(origin + '/signet/playground/');
      await fallbackPage.getByRole('heading', {name: 'Weekly Finance Close'}).waitFor();
      assert.equal(await fallbackPage.evaluate(() => typeof window.SharedArrayBuffer), 'undefined');
      assert.equal(await fallbackPage.evaluate(() => window.crypto.subtle === undefined), mode === 'missing');
      assert.equal(await fallbackPage.getByText('LOCAL RECORDED TRACE').count(), 1);
      await fallbackPage.close();
    }
    const page = await browser.newPage();
    await page.route('**/playground/scenarios/index.json', route => route.fulfill({json: {version: 1, scenarios: ['finbrief-s3', 'test-cartridge']}}));
    await page.route('**/playground/scenarios/test-cartridge/cartridge.json', route => route.fulfill({json: {
      id: 'test-cartridge', title: 'Test cartridge', domain: 'Test', description: 'Synthetic test data',
      actors: {agent: 'Test agent', owner: 'Test owner'}, initial_grant: {target: {repo: 'org/app'}, limit_calls: 1, expires_in: 60},
    }}));
    await page.route('**/playground/scenarios/test-cartridge/trace.json', route => route.fulfill({json: {
      status: 'test', signet_version: 'test', frames: [{beat: 'example', capture: {kind: 'owner', response: {status: 201, body: '{}'}}}],
    }}));
    await page.goto(origin + '/signet/playground/');
    await page.getByRole('heading', {name: 'Weekly Finance Close'}).waitFor();
    await page.getByLabel('Scenario').selectOption('test-cartridge');
    await page.getByRole('heading', {name: 'Test cartridge'}).waitFor();
    await page.getByText('HTTP 201').waitFor();
    assert.equal(await page.getByText('STEP 1 / 1').count(), 1);
    assert.equal(await page.getByText(/org\/app/).count(), 1);
    await page.close();
    console.log('Recorded walkthrough, responsive layout, and same-origin loading passed');
  } finally {
    await browser?.close();
    server.kill('SIGTERM');
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
