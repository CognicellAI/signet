const {chromium} = require('@playwright/test');
const assert = require('node:assert/strict');

(async () => {
  const {preview} = await import('astro');
  const server = await preview({server: {host: '127.0.0.1', port: 0}});
  let browser;
  try {
    const origin = `http://127.0.0.1:${server.port}`;
    browser = await chromium.launch({
      headless: true,
      ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH && {
        executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
      }),
    });
    for (const width of [1440, 390]) {
      const page = await browser.newPage({viewport: {width, height: 900}});
      page.setDefaultTimeout(7000);
      const requests = [],
        errors = [];
      page.on('request', (request) => {
        requests.push(request.url());
        if (request.method() !== 'GET') errors.push(request.method());
      });
      page.on('response', (r) => {
        if (r.status() >= 400) errors.push(r.url());
      });
      page.on('pageerror', (e) => errors.push(e.message));
      const click = (name) => page.getByRole('button', {name, exact: true}).click();
      const nav = (name) => page.getByRole('navigation').getByText(name, {exact: true}).click();
      const see = (text) => page.locator('main').getByText(text).first().waitFor();
      const flow = page.getByRole('region', {name: 'Authorization flow'});
      const result = async (status, called = false) => {
        await flow.getByRole('status').getByText(status, {exact: true}).waitFor();
        assert.equal(await flow.locator('[data-output=true]').getAttribute('data-active'), String(called));
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
      };
      const destinations = async (names, called) => {
        const nodes = flow.locator('[data-provider]');
        assert.deepEqual(await nodes.locator('span').allTextContents(), names);
        assert.deepEqual(
          await flow.locator('[data-provider=called] span').allTextContents(),
          called ? [called] : [],
        );
        assert.deepEqual(
          await flow
            .locator('[data-destination]')
            .evaluateAll((paths) => paths.map((p) => p.dataset.destination)),
          called ? [called] : [],
        );
        const owner = await flow.getByRole('button', {name: /Wallet owner/}).boundingBox();
        const status = await flow.getByRole('status').boundingBox();
        for (const box of await nodes.evaluateAll((els) =>
          els.map((el) => el.getBoundingClientRect().toJSON()),
        )) {
          for (const other of [owner, status]) {
            assert.ok(
              box.x >= other.x + other.width || box.y >= other.y + other.height || box.bottom <= other.y,
            );
          }
        }
      };
      const activity = page.getByRole('region', {name: 'Scenario steps'});
      const step = (n) =>
        activity
          .getByRole('button')
          .nth(n - 1)
          .click();
      const picker = page.getByLabel('Scenario', {exact: true});
      const select = async (id) => {
        await picker.selectOption(id);
        await result('Ready to test');
      };
      await page.goto(origin);
      assert.equal(await page.locator('link[rel="canonical"]').getAttribute('href'), 'https://signetlock.dev/');
      await page.locator('h1').waitFor();
      for (const [price, decision] of [
        [40, 'Needs approval'],
        [120, 'Blocked'],
        [18, 'Allowed'],
      ]) {
        await page.locator('[data-price="' + price + '"]').click();
        assert.equal(await page.locator('output strong').textContent(), decision);
      }
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
      if (width === 1440) {
        await page.locator('a[href="#how"]').click();
        const buttons = page.locator('#how h3 button');
        await buttons.nth(1).click();
        await page.locator('#how li:nth-child(2) button[aria-expanded=true]').waitFor();
        await buttons.nth(2).focus();
        await page.keyboard.press('Enter');
        await page.locator('#how li:nth-child(3) button[aria-expanded=true]').waitFor();
      }
      await click('Revoke access');
      assert.equal(await page.locator('#next-result').textContent(), 'Grant revoked');
      await click('Reset example');
      assert.equal(await page.locator('#next-result').textContent(), 'Allowed');
      await page.locator('#theme').click();
      await page.getByRole('link', {name: 'Try the playground'}).click();
      await page.waitForURL(origin + '/playground/');
      assert.equal(await page.locator('link[rel="canonical"]').getAttribute('href'), 'https://signetlock.dev/playground/');
      await page.locator('button[aria-label="light theme"][aria-pressed=true]').waitFor();
      await click('dark theme');
      await see('Simulated');
      assert.deepEqual(await picker.locator('option').allTextContents(), [
        'Customer Support Agent',
        'Coding Agent Firewall',
        'Autonomous Security Team',
        'Executive Assistant',
      ]);
      await result('Ready to test');
      await click('light theme');
      assert.equal(
        await page.evaluate(() => getComputedStyle(document.body).backgroundColor),
        'rgb(243, 247, 251)',
      );
      await flow.getByText('External vendor').waitFor();
      await flow.getByText('Stripe key sealed').waitFor();
      await click('Lock details');
      await page
        .getByRole('dialog')
        .getByText(/grant limits|remaining usage/)
        .waitFor();
      await page.keyboard.press('Escape');
      await click('Run scenario');
      await result('Allowed', true);
      await result('Awaiting approval');
      await click('Approve');
      await result('Approved', true);
      await click('Next step');
      await click('Retry');
      await result('Cached');
      await see('Budget used $58.00 / $100.00');
      await click('Provider');
      await see('cached receipt');
      await click('Events');
      await see('idempotent_replay');
      await page.locator('details[open]').getByText('did:webvh:').first().waitFor();
      await click('Response');
      await see('TASK_STATE_COMPLETED');
      await step(4);
      await click('Execute');
      await result('Denied');
      await step(5);
      await click('Activate');
      await result('Updated');
      await step(6);
      await click('Execute');
      await result('Denied');
      await see('incident_active');
      assert.ok(await activity.evaluate((el) => el.scrollTop > 0));
      await nav('Audit log');
      await page.getByLabel('Filter by decision').selectOption('Denied');
      assert.equal(await page.getByRole('region', {name: 'History'}).getByRole('button').count(), 2);
      await click('Reset');
      const money = page.getByLabel('Refund amount (USD)');
      await money.fill('22.51');
      await click('Edit limits');
      await page.getByLabel('Require review above (USD)').fill('20');
      await click('Apply amounts');
      await nav('Playground');
      await click('Execute');
      await result('Awaiting approval');
      await click('Cedar');
      await see('context.cost.amount > 2000');
      await nav('Approvals');
      await click('Deny');
      await nav('Playground');
      await result('Denied');
      await see('Budget used $0.00 / $100.00');
      await click('Try again');
      await money.fill('15');
      await click('Reset');
      assert.equal(await money.inputValue(), '18');
      await select('coding-agent-firewall');
      await click('Execute');
      await result('Awaiting approval');
      await nav('Policies');
      await click('Revoke github.issue.comment.v1');
      assert.ok(await page.getByRole('button', {name: 'Revoked github.issue.comment.v1'}).isDisabled());
      await nav('Approvals');
      await see('No pending requests');
      assert.equal(await page.getByRole('region', {name: 'History'}).getByRole('button').count(), 1);
      assert.equal(await page.getByRole('button', {name: 'Approve', exact: true}).count(), 0);
      await nav('Playground');
      await result('Denied');
      await see('grant_revoked');
      await click('Response');
      await see('TASK_STATE_REJECTED');
      await click('Events');
      await see('grant.revoked');
      await click('Try again');
      await click('Execute');
      await result('Denied');
      await see('grant_revoked');
      await step(2);
      await click('Execute');
      await click('Approve');
      await result('Approved', true);
      await destinations(['GitHub', 'Slack'], 'Slack');
      await click('Provider');
      await see('private_note');
      await step(3);
      await click('Execute');
      await result('Denied');
      await click('Reset');
      await click('Execute');
      await result('Awaiting approval');
      await click('Deny');
      await select('security-team');
      await page.getByLabel('Agent', {exact: true}).selectOption('Coding agent');
      await click('Execute');
      await result('Denied');
      await see('no_matching_grant');
      await step(4);
      await click('Execute');
      await result('Denied');
      await step(5);
      await click('Execute');
      await result('Awaiting approval');
      await click('Approve');
      await result('Approved', true);
      await step(8);
      await click('Execute');
      await result('Allowed', true);
      await destinations(['Linear', 'Gitea', 'Slack', 'Twilio'], 'Twilio');
      await step(9);
      await click('Execute');
      await result('Denied');
      await select('executive-assistant');
      const services = ['Google Calendar', 'Salesforce', 'Slack', 'Gmail'];
      await destinations(services);
      await flow.getByRole('button', {name: 'Gmail'}).click();
      await page
        .getByRole('dialog')
        .getByText(/what agents can do in Gmail/)
        .waitFor();
      await click('Close');
      for (let i = 0; i < 3; i++) {
        await step(i + 1);
        await click('Execute');
        await result('Allowed', true);
        await destinations(services, services[i]);
        if (i === 0) {
          await see('The pilot review is on the calendar for 10:00.');
          await click('Cedar');
          await see('The assistant can only read events on today’s work calendar.');
        }
      }
      await step(4);
      await page.getByRole('textbox', {name: 'Body', exact: true}).fill('Test the Thursday meeting.');
      await click('Save draft');
      await result('Drafted');
      await destinations(services);
      await click('Next step');
      assert.equal(
        await page.getByRole('textbox', {name: 'Body', exact: true}).inputValue(),
        'Test the Thursday meeting.',
      );
      await click('Execute');
      await result('Awaiting approval');
      await destinations(services);
      await see('Test the Thursday meeting.');
      await click('Approve');
      await result('Approved', true);
      await destinations(services, 'Gmail');
      await click('Next step');
      await click('Execute');
      await result('Awaiting approval');
      await click('Deny');
      await result('Denied');
      await destinations(services);
      await click('Cedar');
      await see('Approval covers one email');
      await see('Action::"gmail.message.send"');
      await see('!context.approved_step_ups.contains("email-review@1")');
      await see('context.args.to != "sam@example.com"');
      await click('A2A request');
      await see('The target DID identifies the wallet');
      await see('a2a-target-did');
      await see('SendMessage');
      await click('Response');
      await see('TASK_STATE_REJECTED');
      await click('dark theme');
      assert.deepEqual(errors, []);
      assert.ok(
        requests.every(
          (url) => new URL(url).origin === origin && !/trace[.]json|[.]wasm|scenarios\//.test(url),
        ),
      );
      await page.close();
    }
    console.log(
      'Four simulated scenarios, owner controls, responsive layouts and local-only requests passed',
    );
  } finally {
    await browser?.close();
    await server.stop();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
