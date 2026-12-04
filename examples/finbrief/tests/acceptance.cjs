// Usage: node acceptance.cjs PATH/TO/logins.json [app-origin] [wallet-origin]
const {chromium, expect} = require(process.env.FINBRIEF_PLAYWRIGHT || '@playwright/test');
const fs = require('node:fs');
const app = process.argv[3] || 'http://127.0.0.1:8788';
const wallet = process.argv[4] || 'http://localhost:8789';
const passwords = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const timeout = 120_000;

async function login(page, account, service) {
    await page.goto(service === 'app' ? app : wallet);
    await page.getByLabel('Account').selectOption(account);
    await page.getByLabel('Password').fill(passwords[service][account]);
    await page.getByRole('button', {name: 'Sign in', exact: true}).click();
}

async function onboard(browser, account) {
    const context = await browser.newContext();
    const page = await context.newPage();
    if (account === 'carol') await login(page, account, 'wallet');
    await login(page, account, 'app');
    await page.getByRole('button', {name: 'Connect Signet'}).click();
    if (account === 'alice') {
        await page.getByLabel('Account').selectOption(account);
        await page.getByLabel('Password').fill(passwords.wallet[account]);
        await page.getByRole('button', {name:'Sign in', exact:true}).click();
    }
    await expect(page.getByRole('heading', {name: 'Link this account?'})).toBeVisible({timeout});
    if (new URL(page.url()).origin !== wallet) throw Error('wrong approval origin');
    await expect(page.getByText(account === 'alice' ? 'alice@acme.com' : 'carol@beta.com')).toBeVisible({timeout});
    await page.getByRole('button', {name: 'Confirm connection'}).click();
    await expect(page.getByRole('button', {name: 'Enable Weekly Close Review'})).toBeVisible({timeout});
    return page;
}

async function approve(page, expected, amount, forbidden) {
    await page.getByRole('button', {name: 'Enable Weekly Close Review'}).click();
    await expect(page.getByRole('button', {name: 'Approve recurring access'})).toBeVisible({timeout});
    await page.getByRole('button', {name: 'Approve recurring access'}).click({timeout});
    await expect(page.getByText(/1\/4 links issued/)).toBeVisible({timeout});
    await expect(page.locator('article').filter({hasText:'Latest finding'})).toContainText(expected, {timeout});
    await expect(page.locator('article').filter({hasText:'Latest finding'})).toContainText(amount, {timeout});
    await expect(page.locator('main')).not.toContainText(forbidden);
    await page.getByRole('button', {name:'Sign out'}).click();
}

(async () => {
    const browser = await chromium.launch({channel: process.env.FINBRIEF_BROWSER || 'chrome'});
    try {
        const [alice, carol] = await Promise.all(['alice','carol'].map(a => onboard(browser, a)));
        const ops = await browser.newPage();
        await login(ops, 'ops', 'app');
        await Promise.all([approve(alice,/Receivables/i,/18,?400/,/Inventory/i), approve(carol,/Inventory/i,/7,?300/,/Receivables/i)]);
        const aliceRow = ops.locator('article').filter({hasText:'Acme Corp'});
        const carolRow = ops.locator('article').filter({hasText:'Beta Corp'});
        await Promise.all([aliceRow,carolRow].map(row => expect(row).toContainText(/Scheduled · 2\/4/, {timeout})));
        // Sign Alice back in briefly to confirm Week 2 dated finding reflects the changed CSV!
        await login(alice, 'alice', 'app');
        await expect(alice.locator('article').filter({hasText:'Latest finding'})).toContainText(/Duplicate_Invoice_4081/i, {timeout});
        await expect(alice.locator('article').filter({hasText:'Review history'})).toContainText(/Run #1/i, {timeout});
        await expect(alice.locator('article').filter({hasText:'Review history'})).toContainText(/Run #2/i, {timeout});
        await alice.getByRole('button', {name:'Sign out'}).click();
        console.log('Both signed-out customers reached 2/4. Independent evolving CSV findings verified.');
        await alice.goto(wallet);
        await alice.getByRole('button', {name:'Revoke access'}).click();
        await expect(alice.getByText('Revoked · 2/4 links issued')).toBeVisible({timeout});
        await expect(aliceRow).toContainText(/(?:Revoked|Access denied) · 2\/4/, {timeout});
        await expect(carolRow).toContainText(/Scheduled · 3\/4/, {timeout});
        await expect(ops.locator('main')).not.toContainText(/Receivables|Inventory/);
        await carol.goto(wallet);
        await expect(carol.getByText('Active · 3/4 links issued')).toBeVisible({timeout});
        console.log('Alice revoked at 2/4, zero fresh links. Carol completed run 3. Wallet counters verified.');
    } finally {
        await browser.close();
    }
})().catch(err => { console.error(err.message); process.exitCode = 1; });
