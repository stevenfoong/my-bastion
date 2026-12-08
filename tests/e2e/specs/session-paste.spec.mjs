// Pasting into a session. SSH: Ctrl+V, Ctrl+Shift+V and the panel's button
// all paste (guacd's terminal pastes on Ctrl + capital V only), without the
// line break at the end that would run the command. Desktops keep Ctrl+V.
import { test, expect } from '@playwright/test';
import { installApi } from '../lib/api.mjs';

const CTRL = '65507', V = '86', v = '118';
const ins = (...a) => a.map((x) => `${[...x].length}.${x}`).join(',') + ';';

function parse(message) {
    const out = [];
    let args = [], pos = 0;
    while (pos < message.length) {
        const dot = message.indexOf('.', pos);
        const end = dot + 1 + parseInt(message.slice(pos, dot), 10);
        args.push(message.slice(dot + 1, end));
        if (message[end] === ';') { out.push(args); args = []; }
        pos = end + 1;
    }
    return out;
}

// Opens the session page on a stand-in guacd. `sent()` is what the page sent
// since the last clear(): clipboard texts and key presses, in order.
async function open(page, context, { session = {}, url = '/client.html', banner = {}, terminal = false }) {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    let log = [];
    await page.routeWebSocket(/\/ws\//, (ws) => {
        ws.onMessage((m) => log.push(...parse(String(m))));
        ws.send(ins('', 'stand-in') + ins('size', '0', '800', '600') + ins('sync', '1'));
        if (terminal) ws.send(ins('argv', '1', 'text/plain', 'font-size') + ins('end', '1'));
    });
    await installApi(page, { routes: {
        'GET /api/sessions/client.html': { session_id: 'client.html', session_type: 'ssh', ...session },
        'GET /api/sessions/client.html/banner': banner
    } });
    await page.goto(url);
    await expect.poll(() => log.some((i) => i[0] === 'sync')).toBe(true);
    await page.waitForTimeout(300);
    return {
        clear() { log = []; },
        sent() {
            const out = [];
            for (const [op, ...a] of log) {
                if (op === 'clipboard') out.push('');
                if (op === 'blob') out[out.length - 1] += Buffer.from(a[1], 'base64').toString();
                if (op === 'key') out.push((a[1] === '1' ? '+' : '-') + a[0]);
            }
            return out;
        }
    };
}
const copy = (page, text) => page.evaluate((t) => navigator.clipboard.writeText(t), text);

for (const combo of ['Control+v', 'Control+Shift+V']) {
    test(`SSH: ${combo} pastes, and the command waits for Enter`, async ({ page, context }) => {
        const s = await open(page, context, {});
        await copy(page, 'uptime\r\n');
        s.clear();
        const mods = combo.split('+').slice(0, -1);
        for (const m of mods) await page.keyboard.down(m);
        await page.keyboard.down(combo.slice(-1));
        await page.keyboard.down(combo.slice(-1)); // held down: still one paste
        await expect.poll(() => s.sent().includes('-' + V)).toBe(true);
        await page.keyboard.up(combo.slice(-1));
        for (const m of mods.reverse()) await page.keyboard.up(m);
        await expect.poll(() => s.sent().at(-1)).toBe('-' + CTRL);
        const shift = (k) => k !== '+65505' && k !== '-65505';
        expect(s.sent().filter(shift)).toEqual(['+' + CTRL, 'uptime', '+' + V, '-' + V, '-' + CTRL]);
    });
}

test('SSH: the panel button pastes and gives the terminal the keyboard', async ({ page, context }) => {
    const s = await open(page, context, {});
    await page.getByText('📋 Clipboard').click();
    await page.locator('#cp-text').fill('echo one\necho two\n');
    s.clear();
    await page.getByRole('button', { name: 'Paste into terminal' }).click();
    await expect(page.locator('#cp-text')).toBeHidden();
    await page.keyboard.press('Enter');
    await expect.poll(() => s.sent()).toEqual(
        ['echo one\necho two', '+' + CTRL, '+' + V, '-' + V, '-' + CTRL, '+65293', '-65293']);
});

test('SSH through a share link pastes too; a view-only link says no', async ({ page, context }) => {
    let s = await open(page, context, { url: '/client.html?token=t', terminal: true });
    await copy(page, 'uptime');
    s.clear();
    await page.keyboard.press('Control+v');
    await expect.poll(() => s.sent()).toContain('+' + V);

    await page.unrouteAll();
    s = await open(page, context, { url: '/client.html?token=ro', terminal: true, banner: { paste_disabled: true } });
    await page.getByText('📋 Clipboard').click();
    await page.locator('#cp-text').fill('uptime');
    s.clear();
    await page.getByRole('button', { name: 'Paste into terminal' }).click();
    await expect(page.locator('#cp-status')).toHaveText('Pasting into this session is turned off.');
    expect(s.sent()).toEqual([]);
});

test('SSH with pasting off: Ctrl+V goes to the terminal as it is', async ({ page, context }) => {
    const s = await open(page, context, { session: { paste_disabled: true } });
    s.clear();
    await page.keyboard.press('Control+v');
    await expect.poll(() => s.sent()).toContain('+' + v);
    expect(s.sent()).not.toContain('+' + V);
});

test('RDP keeps Ctrl+V, the line break and Send to session', async ({ page, context }) => {
    const s = await open(page, context, { session: { session_type: 'rdp' } });
    await copy(page, 'hello\n');
    s.clear();
    await page.keyboard.down('Control');
    await page.keyboard.press('v');
    await expect.poll(() => s.sent()).toEqual(['+' + CTRL, 'hello\n', '+' + v, '-' + v]);
    await page.keyboard.up('Control');
    await page.getByText('📋 Clipboard').click();
    await page.locator('#cp-text').fill('abc');
    s.clear();
    await page.getByRole('button', { name: 'Send to session' }).click();
    await expect(page.locator('#cp-status')).toHaveText('Sent (3 chars). Now paste it in the session.');
    expect(s.sent()).toEqual(['abc']);
});
