// The home page has connections only; every other page carries the Settings
// list, gated by role through data-role-level on <html> and data-min-role on
// the links. Recordings also shows to someone whose own AI made one.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

const ALL = ['account-link', 'my-creds-nav', 'approvals-link', 'tokens-link', 'recordings-link',
    'sessions-link', 'reports-link', 'admin-link', 'docs-link'];

async function visibleNav(page) {
    const ids = await page.locator('#settings-nav a:visible').evaluateAll(as => as.map(a => a.id));
    return ids.filter(id => ALL.includes(id)).sort();
}

test('the home page has no Settings list; the user menu leads to it', async ({ page }) => {
    await installApi(page, { role: 'admin' });
    await page.goto('/connections.html');
    await settle(page);
    await expect(page.locator('#settings-nav')).toHaveCount(0);
    await page.locator('#user-menu-btn').click();
    await page.locator('#settings-item').click();
    await expect(page.locator('#settings-nav')).toBeVisible();
    await page.locator('#connections-link').click();
    await page.waitForURL('**/connections.html');
});

for (const path of ['/sessions.html', '/recordings.html', '/reports.html', '/admin.html']) {
    test(`admin sees all of Settings on ${path}`, async ({ page }) => {
        await installApi(page, { role: 'admin' });
        await page.goto(path);
        await settle(page);
        await expect(page.locator('html')).toHaveAttribute('data-role-level', '4');
        expect(await visibleNav(page)).toEqual([...ALL].sort());
    });
}

const PERSONAL = ['account-link', 'my-creds-nav', 'approvals-link', 'docs-link'];
for (const [role, links] of [['viewer', PERSONAL], ['operator', [...PERSONAL, 'tokens-link']]]) {
    test(`${role} sees only what is theirs`, async ({ page }) => {
        await installApi(page, { role });
        await page.goto('/approvals.html');
        await settle(page);
        expect(await visibleNav(page)).toEqual([...links].sort());
    });
}

test('Recordings shows to a user whose own AI made one', async ({ page }) => {
    await installApi(page, { routes: { 'GET /api/me': {
        name: 'op@example.com', role: 'operator', groups: [], vault_enabled: true, vault_configured: true, recordings: true
    } } });
    await page.goto('/approvals.html');
    await settle(page);
    await page.locator('#recordings-link').click();
    await expect(page.locator('#rec-own')).toBeVisible();
});

test('the approvals badge shows only while something waits', async ({ page }) => {
    let waiting = [];
    await installApi(page, { routes: { 'GET /api/approvals': () => ({ to_decide: waiting, mine: [] }) } });
    await page.goto('/connections.html');
    await settle(page);
    await expect(page.locator('#approvals-badge')).toBeHidden();
    waiting = [{ id: 'a', status: 'pending' }, { id: 'b', status: 'pending' }];
    await page.reload();
    await expect(page.locator('#approvals-badge')).toHaveText('2 approvals waiting');
});
