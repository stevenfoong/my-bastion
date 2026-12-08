// Single sign-on settings on the Admin page: tested before they are used.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

const settings = {
    issuer_url: 'https://login.example.com', client_id: 'mybastion', redirect_uri: 'https://b.example.com/auth/callback',
    default_role: 'operator', auto_create_users: false, allow_unverified_email: false, groups_claim: 'groups', extra_scopes: ['groups']
};
const off = { locked: false, enabled: false, settings: null, fresh: true, trial: null };

test('set up, test, then use', async ({ page }) => {
    let state = off;
    const api = await installApi(page, { routes: {
        'GET /api/admin/sso': () => state,
        'POST /api/admin/sso/test': () => {
            state = { ...off, trial: { settings, by: 'x', mine: true, email: 'boss@example.com', name: 'Boss',
                groups: ['ops', 'staff'], account: 'ok', role: 'admin', safe: true } };
            return { url: '/admin.html?from=provider#sso' };
        },
        'POST /api/admin/sso/activate': () => { state = { ...off, enabled: true, settings }; return { ok: true }; }
    } });
    await page.goto('/admin.html#sso');
    await settle(page);
    await expect(page.locator('#sso-state')).toHaveText('Off.');
    await expect(page.locator('#sso-off-btn')).toBeHidden();
    expect(await page.inputValue('#sso-redirect')).toBe(new URL(page.url()).origin + '/auth/callback');
    await page.fill('#sso-issuer', 'https://login.example.com');
    await page.fill('#sso-client-id', 'mybastion');
    await page.fill('#sso-secret', 's3cret');
    await page.selectOption('#sso-create', 'viewer');
    await expect(page.locator('#sso-create-warning')).toBeVisible();
    await page.selectOption('#sso-create', '');
    await page.click('#sso-test-btn');
    await page.waitForURL('**/admin.html?from=provider#sso');
    await expect(page.locator('#sso-trial-text')).toContainText('worked: Boss, boss@example.com');
    await expect(page.locator('#sso-trial-text')).toContainText('ops, staff');
    const sent = api.calls.find(c => c.path === '/api/admin/sso/test').body;
    expect(sent.client_secret).toBe('s3cret');
    expect(sent.settings).toMatchObject({ client_id: 'mybastion', auto_create_users: false, extra_scopes: [] });

    await page.click('#sso-activate-btn');
    await expect(page.locator('#sso-state')).toHaveText('On: https://login.example.com');
    await expect(page.locator('#sso-trial')).toBeHidden();
    await expect(page.locator('#sso-off-btn')).toBeVisible();
    expect(await page.inputValue('#sso-scopes')).toBe('groups');
});

test('a failed test says why and keeps what was typed', async ({ page }) => {
    await installApi(page, { routes: {
        'GET /api/admin/sso': { ...off, trial: { settings, by: 'x', mine: true, error: 'invalid_client' } }
    } });
    await page.goto('/admin.html#sso');
    await settle(page);
    await expect(page.locator('#sso-trial-text')).toContainText('did not work: invalid_client');
    await expect(page.locator('#sso-activate-btn')).toBeHidden();
    expect(await page.inputValue('#sso-issuer')).toBe('https://login.example.com');
});

test('settings that would lock everyone out cannot be used', async ({ page }) => {
    await installApi(page, { routes: {
        'GET /api/admin/sso': { ...off, trial: { settings, by: 'x', mine: true, email: 'a@b.c', name: '', groups: [],
            account: 'none', role: null, safe: false } }
    } });
    await page.goto('/admin.html#sso');
    await settle(page);
    await expect(page.locator('#sso-trial-text')).toContainText('no admin could sign in afterwards');
    await expect(page.locator('#sso-activate-btn')).toBeHidden();
});

test('an old sign-in must be confirmed, and the config file locks the page', async ({ page }) => {
    let state = { ...off, fresh: false };
    await installApi(page, { routes: { 'GET /api/admin/sso': () => state } });
    await page.goto('/admin.html#sso');
    await settle(page);
    await expect(page.locator('#sso-again-btn')).toBeVisible();
    await expect(page.locator('#sso-form')).toBeHidden();
    state = { ...off, locked: true, enabled: true, settings };
    await page.reload();
    await settle(page);
    await expect(page.locator('#sso-state')).toContainText('configuration file');
    await expect(page.locator('#sso-form')).toBeHidden();
    await expect(page.locator('#sso-confirm')).toBeHidden();
});
