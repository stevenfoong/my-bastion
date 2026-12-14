// Password accounts: the sign-in page (first admin account, the steps of a
// sign-in, where it goes afterwards), My account, and the Admin page.
import { test, expect } from '@playwright/test';
import { installApi, settle } from '../lib/api.mjs';

const QR = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M0 0h10v10H0z"/></svg>';
const CODES = ['aaaa-bbbb', 'cccc-dddd'];
const fail = (status, body) => ({ status, contentType: 'application/json', body: JSON.stringify(body) });

// Signed out until a sign-in answers "done".
function signedOut(status, routes = {}) {
    const me = { in: false };
    const answer = (body) => { if (body.step === 'done') me.in = true; return body; };
    return {
        'GET /api/me': () => me.in ? { name: 'boss@example.com', role: 'admin', groups: [] } : fail(401, { error: 'no' }),
        'GET /api/auth/status': { oidc_enabled: false, ...status },
        ...Object.fromEntries(Object.entries(routes).map(([k, f]) => [k, (req) => answer(f(req.postDataJSON()))]))
    };
}

test('the first admin account: API key once, then My account', async ({ page }) => {
    const api = await installApi(page, { routes: {
        ...signedOut({ setup_needed: true, password_accounts: true }, {
            'POST /api/auth/setup': () => ({ ok: true }),
            'POST /api/auth/password': () => ({ step: 'done' })
        }),
        'GET /api/me/account': { email: 'boss@example.com', name: 'Boss', role: 'admin', has_password: true, totp_enabled: false }
    } });
    await page.goto('/');
    await expect(page.locator('#setup-form')).toBeVisible();
    await expect(page.locator('#login-form')).toBeHidden();
    await page.fill('#setup-key', 'the-key');
    await page.fill('#setup-email', 'boss@example.com');
    await page.fill('#setup-password', 'correct horse battery');
    await page.fill('#setup-password-again', 'something else entirely');
    await page.click('#setup-form button');
    await expect(page.locator('#setup-form .form-error')).toContainText('not the same');
    await page.fill('#setup-password-again', 'correct horse battery');
    await page.click('#setup-form button');
    await page.waitForURL('**/account.html?welcome=1');
    await expect(page.locator('#welcome')).toBeVisible();
    await expect(page.locator('#totp-start-form')).toBeVisible();
    expect(await page.evaluate(() => sessionStorage.getItem('mybastion_api_key'))).toBeNull();
    expect(api.calls.filter(c => c.path === '/api/auth/setup')).toHaveLength(1);
});

test('every step of a sign-in, then the page it was for', async ({ page }) => {
    const api = await installApi(page, { routes: signedOut({ password_login: true }, {
        'POST /api/auth/password': (b) => b.password === 'right' ? { step: 'code', ticket: 't1' } : fail(401, { error: 'wrong email or password' }),
        'POST /api/auth/password/step': (b) => ({
            t1: fail(401, { error: 'wrong code', ticket: 't2' }),
            t2: { step: 'new_password', ticket: 't3' },
            t3: { step: 'enroll', ticket: 't4', secret: 'ABCDEF', qr: QR },
            t4: { step: 'done', recovery_codes: CODES }
        })[b.ticket]
    }) });
    await page.goto('/?next=' + encodeURIComponent('/recordings.html?x=1'));
    await page.fill('#pw-email', 'ann@example.com');
    await page.fill('#pw-password', 'wrong');
    await page.click('#password-form button');
    await expect(page.locator('#password-form .form-error')).toHaveText('wrong email or password');
    await page.fill('#pw-password', 'right');
    await page.click('#password-form button');
    await page.fill('#code-input', '000000');
    await page.click('#code-form button');
    await expect(page.locator('#code-form .form-error')).toHaveText('wrong code');
    await page.fill('#code-input', '123456');
    await page.click('#code-form button');
    await page.fill('#new-password', 'a long new password');
    await page.fill('#new-password-again', 'a long new password');
    await page.click('#new-password-form button');
    await expect(page.locator('#enroll-qr svg')).toBeVisible();
    await expect(page.locator('#enroll-secret')).toHaveText('ABCDEF');
    await page.fill('#enroll-code', '654321');
    await page.click('#enroll-form button');
    await expect(page.locator('#recovery-codes')).toHaveText(CODES.join('\n'));
    await page.click('#recovery-form button');
    await page.waitForURL('**/recordings.html?x=1');
    expect(api.calls.filter(c => c.path.endsWith('/step')).map(c => c.body.ticket)).toEqual(['t1', 't2', 't3', 't4']);
});

for (const next of ['https://evil.example/', '//evil.example/', '/\\evil.example/', '/.//evil.example/', 'javascript:alert(1)']) {
    test(`next=${next} stays on this server`, async ({ page }) => {
        await installApi(page, { routes: signedOut({ password_login: true }, { 'POST /api/auth/password': () => ({ step: 'done' }) }) });
        await page.goto('/?next=' + encodeURIComponent(next));
        await page.fill('#pw-email', 'ann@example.com');
        await page.fill('#pw-password', 'right');
        await page.click('#password-form button');
        await page.waitForURL('**/connections.html');
    });
}

test('a sign-in that ran out goes back to the password', async ({ page }) => {
    await installApi(page, { routes: signedOut({ password_login: true }, {
        'POST /api/auth/password': () => ({ step: 'code', ticket: 't1' }),
        'POST /api/auth/password/step': () => fail(401, { error: 'this sign-in has expired: start again' })
    }) });
    await page.goto('/');
    await page.fill('#pw-email', 'ann@example.com');
    await page.fill('#pw-password', 'right');
    await page.click('#password-form button');
    await page.fill('#code-input', '123456');
    await page.click('#code-form button');
    await expect(page.locator('#password-form .form-error')).toContainText('start again');
});

test('My account turns 2FA on and changes the password', async ({ page }) => {
    let on = false;
    const api = await installApi(page, { role: 'operator', routes: {
        'GET /api/me/account': () => ({ email: 'ann@example.com', name: 'Ann', role: 'operator', has_password: true,
            totp_enabled: on, recovery_left: 8, require_2fa: false }),
        'POST /api/me/2fa/start': { secret: 'ABCDEF', qr: QR },
        'POST /api/me/2fa/confirm': () => { on = true; return { recovery_codes: CODES }; },
        'POST /api/me/password': { ok: true }
    } });
    await page.goto('/connections.html');
    await settle(page);
    await page.click('#user-menu-btn');
    await page.click('#settings-item');
    await page.waitForURL('**/account.html');
    await expect(page.locator('#welcome')).toBeHidden();
    await page.fill('#start-password', 'pw');
    await page.click('#totp-start-form button');
    await expect(page.locator('#totp-qr svg')).toBeVisible();
    await page.fill('#confirm-code', '123456');
    await page.click('#totp-confirm-form button');
    await expect(page.locator('#recovery-codes')).toHaveText(CODES.join('\n'));
    await page.click('#recovery-saved');
    await expect(page.locator('#totp-state')).toContainText('Recovery codes left: 8');

    await page.fill('#current-password', 'old');
    await page.fill('#new-password', 'a long new password');
    await page.fill('#new-password-again', 'a long new password');
    await page.click('#password-form button');
    await expect(page.locator('#password-form .form-note')).toContainText('Password changed');
    expect(api.calls.find(c => c.path === '/api/me/password').body)
        .toEqual({ current_password: 'old', new_password: 'a long new password' });
});

test('admins give, reset and remove passwords', async ({ page }) => {
    const users = [
        { id: 1, email: 'ann@example.com', name: 'Ann', role: 'operator', disabled: false, has_password: true, totp_enabled: true },
        { id: 2, email: 'bob@example.com', name: 'Bob', role: 'viewer', disabled: false, has_password: false, totp_enabled: false }
    ];
    const api = await installApi(page, { routes: {
        'GET /api/auth/status': { oidc_enabled: false, password_login: true, password_accounts: true },
        'GET /api/users': users,
        'POST /api/users': { ok: true },
        'POST /api/users/cat%40example.com/password': { temporary_password: 'temp-for-cat' },
        'DELETE /api/users/ann%40example.com/2fa': { ok: true }
    } });
    await page.goto('/admin.html#users');
    await settle(page);
    const rows = page.locator('#users-body tr');
    await expect(rows.nth(0)).toContainText('yes, with 2FA');
    await expect(rows.nth(1).locator('.user-password')).toHaveText('give password');
    await expect(rows.nth(1).locator('.user-2fa, .user-no-password')).toHaveCount(0);

    await page.fill('#new-user-email', 'cat@example.com');
    await page.click('#add-user-btn');
    await expect(page.locator('#rg-dialog-secret')).toHaveText('temp-for-cat');
    await expect(page.locator('#rg-dialog-title')).toHaveText('Temporary password for cat@example.com');
    await page.click('#rg-dialog-ok');

    await rows.nth(0).locator('.user-2fa').click();
    await page.click('#rg-dialog-ok');
    await expect.poll(() => api.calls.some(c => c.method === 'DELETE' && c.path.endsWith('/2fa'))).toBe(true);
});
