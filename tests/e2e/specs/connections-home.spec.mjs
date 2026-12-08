// The home page: four recent names over one tree. A folder opens in place
// with its connections under it, one folder at a time.
import { test, expect } from '@playwright/test';
import { installApi, settle, fixtureFolders, entry } from '../lib/api.mjs';

test.use({ viewport: { width: 1400, height: 600 } });

const row = (page, re) => page.locator('.folder-row').filter({ hasText: re }).first();

test('folders start closed, open in place and close again', async ({ page }) => {
    await installApi(page);
    await page.goto('/connections.html');
    await settle(page);
    await expect(page.locator('.entries-table')).toBeHidden();
    await row(page, /beta/).click();
    const beta = page.locator('#folder-list > li.selected');
    await expect(beta).toContainText('beta');
    await expect(beta.locator('[data-connect]').first()).toBeVisible();
    await row(page, /tenant-03/).click();
    await expect(page.locator('#folder-list > li.selected')).toContainText('tenant-03-ssh');
    await expect(page.locator('.entries-table')).toHaveCount(1);
    await row(page, /tenant-03/).click();
    await expect(page.locator('.entries-table')).toBeHidden();
});

test('opening a folder leaves its row under the pointer', async ({ page }) => {
    const folders = fixtureFolders();
    const big = folders.find(f => f.name === 'beta');
    for (let i = 1; i <= 60; i++) big.entries.push(entry(`host-${i}`, 'ssh'));
    await installApi(page, { folders });
    await page.goto('/connections.html');
    await settle(page);
    await row(page, /beta/).click();
    await expect(page.locator('.entries-table tbody tr')).toHaveCount(62);
    const next = row(page, /tenant-05/);
    await next.scrollIntoViewIfNeeded();
    const before = (await next.boundingBox()).y;
    await next.click();
    await expect(page.locator('#folder-list > li.selected')).toContainText('tenant-05-ssh');
    const after = (await next.boundingBox()).y;
    // The page may be too short now to keep it exactly there; it stays in view.
    expect(after).toBeGreaterThanOrEqual(Math.min(before, 56) - 1);
    expect(after).toBeLessThan(600);
});

const open = n => ({
    session_id: `${n}`.repeat(8) + '-1111-4111-8111-111111111111', session_type: 'ssh', status: 'active',
    created_at: `2026-12-09T0${n}:00:00Z`, client_url: `/client/${`${n}`.repeat(8)}-1111-4111-8111-111111111111`,
    hostname: `open-${n}`, username: 'root', active_connections: 1, created_by: 'tester@example.com',
    address_book_entry: n === 1 ? 'shared/acme/web01' : undefined
});
const recent = (folder, e) => ({ scope: 'shared', folder, entry: e });

test('Recent has four names: open sessions first, no connection twice', async ({ page }) => {
    const api = await installApi(page, { sessions: [open(1), open(2)], routes: { 'GET /api/me/recent': [
        recent('acme', entry('web01', 'ssh')), recent('acme', entry('dc01', 'rdp')),
        recent('beta', entry('app01', 'ssh')), recent('acme', entry('portal', 'web'))
    ] } });
    await page.goto('/connections.html');
    await settle(page);
    await expect(page.locator('.recent-name')).toHaveText(['open-2', 'open-1', 'dc01', 'app01']);
    await expect(page.locator('.recent-state')).toHaveCount(2);
    // One that is not open connects again.
    const popup = page.waitForEvent('popup');
    await page.locator('.recent-open', { hasText: 'app01' }).click();
    await popup;
    await expect.poll(() => api.calls.some(c => c.path.endsWith('/shared/beta/entries/app01/connect'))).toBe(true);
});

test('more than four open sessions can all be reached', async ({ page }) => {
    await installApi(page, { sessions: [1, 2, 3, 4, 5, 6].map(open) });
    await page.goto('/connections.html');
    await settle(page);
    await expect(page.locator('.recent-item')).toHaveCount(4);
    await page.locator('#recent-more').click();
    await expect(page.locator('.recent-item')).toHaveCount(6);
});

test('an open session is gone back to in its own window, not opened twice', async ({ page, context }) => {
    // Stands in for client.html, which names its window like this.
    await context.route('**/client/**', r => r.fulfill({ contentType: 'text/html',
        body: '<script>window.name = "mb-session-" + location.pathname.split("/")[2]; window.loads = (window.loads || 0) + 1; window.mark = Math.random();</script>' }));
    await installApi(page, { sessions: [open(1)] });
    await page.goto('/connections.html');
    await settle(page);
    const [win] = await Promise.all([page.waitForEvent('popup'), page.evaluate(u => { window.open(u, '_blank'); }, open(1).client_url)]);
    await win.waitForLoadState();
    const mark = await win.evaluate(() => window.mark);
    await page.locator('.recent-open').click();
    await page.waitForTimeout(500);
    expect(context.pages().length).toBe(2);
    expect(await win.evaluate(() => window.mark), 'the window was not reloaded').toBe(mark);
    // Its window is gone: the session opens in a new one.
    await win.close();
    const [again] = await Promise.all([page.waitForEvent('popup'), page.locator('.recent-open').click()]);
    await again.waitForURL('**/client/11111111-*');
});

test('a session is ended from its menu', async ({ page }) => {
    const api = await installApi(page, { sessions: [open(1)] });
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('#recent-list .more > summary').click();
    await page.locator('#recent-list [data-end]').click();
    await page.locator('#rg-dialog-ok').click();
    await expect.poll(() => api.calls.some(c => c.method === 'DELETE' && c.path === `/api/sessions/${open(1).session_id}`)).toBe(true);
});

// "host (Tenant)" names render as two lines. Without their CSS the two spans
// ran together as "web01.acme.internalAcme Holdings".
test('a "host (Tenant)" name reads as the host over the tenant', async ({ page }) => {
    const folders = fixtureFolders();
    folders.find(f => f.name === 'beta').entries.push(
        entry('web01', 'ssh', { display_name: 'web01.acme.internal (Acme Holdings)' }));
    await installApi(page, { folders });
    await page.goto('/connections.html');
    await settle(page);
    await page.locator('.folder-row').filter({ hasText: /beta/ }).first().click();
    const cell = page.locator('td:has(.entry-name)').first();
    await expect(cell).toBeVisible();
    expect(await cell.innerText()).toBe('web01.acme.internal\nAcme Holdings');
    const host = await cell.locator('.entry-name').boundingBox();
    const tenant = await cell.locator('.entry-sub').boundingBox();
    expect(tenant.y, 'the tenant sits below the host').toBeGreaterThanOrEqual(host.y + host.height - 1);
});
