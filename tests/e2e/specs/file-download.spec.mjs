// Downloads from the file panel, against a stand-in guacd that, like the
// real one, sends a file 4 KB at a time, each piece after an ack, and
// answers a file it will not send with nothing at all.
import { test, expect } from '@playwright/test';
import { installApi } from '../lib/api.mjs';

const INDEX = 'application/vnd.glyptodon.guacamole.stream-index+json';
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

const big = Buffer.alloc(10000, 0);
for (let i = 0; i < big.length; i++) big[i] = (i * 7) % 256;
const FILES = { '/notes.txt': Buffer.from('hello\n'), '/big.bin': big };

async function open(page, sessionType = 'ssh') {
    const streams = {};   // stream -> remaining chunks (null: end next)
    let next = 10;
    const send = (ws, stream) => {
        const left = streams[stream];
        if (!left) return;
        if (left.length === 0) { ws.send(ins('end', stream)); delete streams[stream]; return; }
        ws.send(ins('blob', stream, left.shift().toString('base64')));
    };
    await page.routeWebSocket(/\/ws\//, (ws) => {
        ws.onMessage((m) => {
            for (const [op, ...a] of parse(String(m))) {
                if (op === 'get') {
                    const [obj, name] = a;
                    const s = String(next++);
                    let data, mime;
                    if (name === '/') { mime = INDEX; data = Buffer.from(JSON.stringify(
                        Object.fromEntries(Object.keys(FILES).concat('/locked.txt').map((f) => [f, 'application/octet-stream'])))); }
                    else if (FILES[name]) { mime = 'application/octet-stream'; data = FILES[name]; }
                    else continue; // refused: guacd answers nothing
                    streams[s] = [];
                    for (let i = 0; i < data.length; i += 4096) streams[s].push(data.subarray(i, i + 4096));
                    ws.send(ins('body', obj, s, mime, name));
                }
                if (op === 'ack' && a[2] === '0') send(ws, a[0]);
            }
        });
        ws.send(ins('', 'stand-in') + ins('size', '0', '800', '600') + ins('sync', '1')
            + ins('filesystem', '0', 'SFTP'));
        if (sessionType === 'rdp') {
            const s = String(next++);
            streams[s] = [Buffer.from('from the shared drive')];
            setTimeout(() => ws.send(ins('file', s, 'text/plain', 'report.txt')), 500);
        }
    });
    await installApi(page, { routes: {
        'GET /api/sessions/client.html': { session_id: 'client.html', session_type: sessionType }
    } });
    await page.clock.install();
    await page.goto('/client.html');
}

async function download(page, name) {
    const wait = page.waitForEvent('download');
    await page.locator(`.fp-dl[data-name="${name}"]`).click();
    const d = await wait;
    const chunks = [];
    for await (const c of await d.createReadStream()) chunks.push(c);
    return { name: d.suggestedFilename(), data: Buffer.concat(chunks) };
}

test('files download whole, small and over several pieces', async ({ page }) => {
    await open(page);
    await page.getByText('Files', { exact: true }).click();
    await expect(page.locator('.fp-dl')).toHaveCount(3);

    const small = await download(page, 'notes.txt');
    expect(small).toEqual({ name: 'notes.txt', data: FILES['/notes.txt'] });
    await expect(page.locator('#fp-status')).toHaveText('Downloaded notes.txt (6 B)');

    const large = await download(page, 'big.bin');
    expect(large.data.equals(big)).toBe(true);
    await expect(page.locator('#fp-status')).toHaveText('Downloaded big.bin (10 KB)');
});

test('a file guacd refuses gives a message, not a wait forever', async ({ page }) => {
    await open(page);
    await page.getByText('Files', { exact: true }).click();
    await page.locator('.fp-dl[data-name="locked.txt"]').click();
    await expect(page.locator('#fp-status')).toHaveText('Downloading locked.txt...');
    await page.clock.runFor(11000);
    await expect(page.locator('#fp-status')).toHaveText('Could not download locked.txt. The SSH user may '
        + 'not be allowed to read it, or downloads are turned off for this connection.');
    await page.clock.runFor(10000);
    await expect(page.locator('#fp-status')).toHaveText(/Could not download/);
});

test('a file the session sends (RDP shared drive) is saved', async ({ page }) => {
    const wait = page.waitForEvent('download');
    await open(page, 'rdp');
    const d = await wait;
    const chunks = [];
    for await (const c of await d.createReadStream()) chunks.push(c);
    expect(d.suggestedFilename()).toBe('report.txt');
    expect(Buffer.concat(chunks).toString()).toBe('from the shared drive');
});
