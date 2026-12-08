/*
 * The header, the user menu and the Settings sidebar, shared by every
 * signed-in page.
 *
 * A page has its .brand-row (the server writes the site's title and logo into
 * it) and, right after it, <script src="/shell.js"></script>. Loaded there it
 * runs before the first paint, so nothing pops in. The connections page is
 * the home page and has no sidebar; every other page is part of Settings.
 *
 * Links carry data-min-role; the stylesheet shows them by the role level the
 * server writes on <html data-role-level> (see mybastion.css). An API key is
 * never on the page request, so those users are raised to admin here.
 *
 * Also here: the theme (applyThemeColors, initTheme), the site title, log out,
 * and the count of requests waiting for this user's approval.
 */
(function () {
    'use strict';
    var root = document.documentElement;
    var path = location.pathname.replace(/^\/$/, '/index.html');
    var isHome = path === '/connections.html';

    // [label, href, lowest role, id]
    var GROUPS = [
        ['Personal', [
            ['My account', '/account.html', null, 'account-link'],
            ['My credentials', '/connections.html#my-credentials', null, 'my-creds-nav'],
            ['Approvals', '/approvals.html', null, 'approvals-link'],
            ['Tokens', '/tokens.html', 'operator', 'tokens-link'],
            ['Recordings', '/recordings.html', null, 'recordings-link']
        ]],
        ['Activity', [
            ['Sessions', '/sessions.html', 'poweruser', 'sessions-link'],
            ['Reports', '/reports.html', 'poweruser', 'reports-link']
        ], 'poweruser'],
        ['Access', [
            ['Users', '/admin.html#users', 'admin'],
            ['Single sign-on', '/admin.html#sso', 'admin'],
            ['Group roles', '/admin.html#groups', 'admin'],
            ['User tokens', '/admin.html#user-tokens', 'admin']
        ], 'admin'],
        ['Security', [
            ['Policies', '/admin.html#policies', 'admin'],
            ['AI agents', '/admin.html#ai-agents', 'admin']
        ], 'admin'],
        ['Logs', [
            ['Policy log', '/admin.html#policy-log', 'admin'],
            ['SSH commands', '/admin.html#ssh-commands', 'admin'],
            ['Connections log', '/admin.html#connections-log', 'admin'],
            ['Token log', '/admin.html#token-log', 'admin']
        ], 'admin'],
        ['System', [
            ['Status', '/admin.html#status', 'admin', 'admin-link'],
            ['Docs', '/docs.html', null, 'docs-link']
        ]]
    ];

    function el(tag, attrs, text) {
        var e = document.createElement(tag);
        for (var k in attrs || {}) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
        if (text != null) e.textContent = text;
        return e;
    }
    function apiKey() { try { return sessionStorage.getItem('mybastion_api_key'); } catch (e) { return null; } }
    function headers() { var k = apiKey(); return k ? { Authorization: 'Bearer ' + k } : {}; }

    // A session tab that came back here is no longer that session's window.
    if (/^mb-session-/.test(window.name)) window.name = '';

    if (apiKey()) root.setAttribute('data-role-level', '4');

    // ── Header ──
    var brand = document.querySelector('.brand-row');
    var home = el('a', { href: '/connections.html', 'class': 'brand-link', title: 'All connections' });
    while (brand.firstChild) home.appendChild(brand.firstChild);
    brand.appendChild(home);
    // search.js puts its box and "Connect to a host" between these two.
    var right = el('div', { 'class': 'brand-right' });
    var badge = el('a', { href: '/approvals.html', id: 'approvals-badge', hidden: '' });
    right.appendChild(badge);

    var wrap = el('span', { id: 'user-menu-wrapper' });
    var btn = el('button', { type: 'button', id: 'user-menu-btn', 'aria-haspopup': 'true', 'aria-expanded': 'false' });
    var who = el('span', { id: 'user-menu-name' }, 'Menu');
    btn.appendChild(who);
    btn.appendChild(el('span', { 'class': 'um-caret', 'aria-hidden': 'true' }, '▾'));
    var menu = el('div', { id: 'user-menu' });
    if (!isHome) menu.appendChild(el('a', { 'class': 'um-item', href: '/connections.html' }, 'Connections'));
    menu.appendChild(el('a', { 'class': 'um-item', href: '/connections.html#my-credentials', id: 'my-creds-item' }, 'My credentials'));
    menu.appendChild(el('a', { 'class': 'um-item', href: '/account.html', id: 'settings-item' }, 'Settings'));
    if (isHome) {
        var kb = el('details', { 'class': 'um-details' });
        kb.appendChild(el('summary', { 'class': 'um-item' }, 'Keyboard layout'));
        var kbBox = el('div', { 'class': 'um-kb', id: 'um-kb' });
        kbBox.appendChild(el('select', { id: 'um-kb-layout', 'aria-label': 'My keyboard layout' }));
        kbBox.appendChild(el('div', { 'class': 'um-kb-hint' }, "For RDP and desktop connections that don't set their own. Remembered in this browser."));
        kb.appendChild(kbBox);
        menu.appendChild(kb);
    }
    var th = el('details', { 'class': 'um-details' });
    th.appendChild(el('summary', { 'class': 'um-item' }, 'Theme'));
    th.appendChild(el('div', { id: 'um-theme-list' }));
    menu.appendChild(th);
    if (isHome) menu.appendChild(el('button', { type: 'button', 'class': 'um-item', id: 'show-tour-item' }, 'Welcome tour'));
    menu.appendChild(el('div', { 'class': 'um-divider' }));
    menu.appendChild(el('button', { type: 'button', 'class': 'um-item', id: 'logout-item' }, 'Log out'));
    wrap.appendChild(btn);
    wrap.appendChild(menu);
    right.appendChild(wrap);
    brand.appendChild(right);

    function openMenu(on) {
        menu.style.display = on ? 'block' : 'none';
        btn.setAttribute('aria-expanded', on ? 'true' : 'false');
    }
    btn.addEventListener('click', function () { openMenu(menu.style.display !== 'block'); });
    document.addEventListener('click', function (e) { if (!wrap.contains(e.target)) openMenu(false); });
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && menu.style.display === 'block') { openMenu(false); btn.focus(); }
    });

    document.getElementById('logout-item').addEventListener('click', function () {
        try { sessionStorage.removeItem('mybastion_api_key'); } catch (e) {}
        fetch('/auth/logout', { credentials: 'same-origin' })
            .finally(function () { window.location.href = '/'; });
    });

    // ── Settings sidebar ──
    if (!isHome) {
        document.body.classList.add('settings-page');
        var nav = el('nav', { id: 'settings-nav', 'aria-label': 'Settings' });
        nav.appendChild(el('a', { href: '/connections.html', 'class': 'nav-back', id: 'connections-link' }, '← Connections'));
        GROUPS.forEach(function (g) {
            nav.appendChild(el('div', { 'class': 'nav-group', 'data-min-role': g[2] }, g[0]));
            g[1].forEach(function (l) {
                nav.appendChild(el('a', { href: l[1], 'data-min-role': l[2], id: l[3] }, l[0]));
            });
        });
        brand.parentNode.insertBefore(nav, brand.nextSibling);
        var mark = function () {
            var here = path + (path === '/admin.html' ? (location.hash || '#status') : '');
            nav.querySelectorAll('a').forEach(function (a) {
                var on = a.getAttribute('href') === here;
                a.classList.toggle('active', on);
                if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
            });
        };
        mark();
        window.addEventListener('hashchange', mark);
    }

    // ── Who is signed in ──
    fetch('/api/me', { headers: headers(), credentials: 'same-origin' })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (me) {
            if (!me) return;
            who.textContent = me.name || 'Menu';
            var level = apiKey() ? 4 : ({ admin: 4, poweruser: 3, operator: 2, viewer: 1 }[me.role] || 0);
            root.setAttribute('data-role-level', String(level));
            if (me.recordings) root.setAttribute('data-recordings', '');
            pollApprovals();
            setInterval(function () { if (!document.hidden) pollApprovals(); }, 30000);
        })
        .catch(function () {});

    // Requests this user can decide now. Someone is waiting on each of them,
    // so it shows in the header, and only then.
    function pollApprovals() {
        fetch('/api/approvals', { headers: headers(), credentials: 'same-origin' })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (data) {
                var n = ((data && data.to_decide) || []).length;
                badge.hidden = n === 0;
                badge.textContent = n + (n === 1 ? ' approval waiting' : ' approvals waiting');
            })
            .catch(function () {});
    }

    // ── Theme ──
    var presets = {}, adminPreset = 'light';
    var DESCRIPTIONS = {
        light: 'Clean white and blue, the default', dark: 'Navy and cyan', 'high-contrast': 'Maximum readability',
        terminal: 'Retro green on black', nord: 'Arctic, muted blues', corporate: 'Slate and steel blue',
        aurora: 'Midnight blue', jaguar: 'Racing green and gold'
    };
    function applyThemeColors(colors) {
        for (var k in colors) root.style.setProperty('--' + k.replace(/_/g, '-'), colors[k]);
        var s = document.getElementById('bg-pattern-style');
        if (!s) { s = el('style', { id: 'bg-pattern-style' }); document.head.appendChild(s); }
        s.textContent = colors.bg_pattern && colors.bg_pattern !== 'none'
            ? 'body{background-image:' + colors.bg_pattern + ';background-attachment:fixed}' : '';
        try { localStorage.setItem('mybastion_theme_colors', JSON.stringify(colors)); } catch (e) {}
    }
    function initTheme(t) {
        if (!t) return;
        presets = t.presets || {};
        adminPreset = t.admin_preset || 'light';
        var chosen = null;
        try { chosen = localStorage.getItem('mybastion_theme'); } catch (e) {}
        var active = chosen && presets[chosen] ? chosen : adminPreset;
        var colors = active === adminPreset ? t.admin_colors : presets[active];
        if (colors) applyThemeColors(colors);
        var logo = document.getElementById('site-logo');
        if (t.logo_url && logo && logo.getAttribute('src') !== t.logo_url) logo.src = t.logo_url;
        var list = document.getElementById('um-theme-list');
        list.textContent = '';
        Object.keys(presets).forEach(function (name) {
            var item = el('button', { type: 'button', 'class': 'um-item' + (name === active ? ' active' : '') });
            var sw = el('span', { 'class': 'um-swatch' });
            sw.style.background = 'linear-gradient(135deg,' + presets[name].primary + ' 50%,' + presets[name].bg + ' 50%)';
            item.appendChild(sw);
            var info = el('span', { 'class': 'um-theme-info' });
            info.appendChild(el('span', { 'class': 'um-theme-name' }, name));
            info.appendChild(el('span', { 'class': 'um-theme-desc' }, DESCRIPTIONS[name] || ''));
            item.appendChild(info);
            item.addEventListener('click', function () {
                try { localStorage.setItem('mybastion_theme', name); } catch (e) {}
                applyThemeColors(name === adminPreset && t.admin_colors ? t.admin_colors : presets[name]);
                list.querySelectorAll('.um-item').forEach(function (i) { i.classList.remove('active'); });
                item.classList.add('active');
            });
            list.appendChild(item);
        });
    }
    fetch('/api/auth/status').then(function (r) { return r.json(); }).then(function (d) {
        if (d.site_title) {
            var sep = document.title.indexOf(' - ');
            document.title = d.site_title + (sep < 0 ? '' : document.title.slice(sep));
            document.querySelector('.brand-link h1').textContent = d.site_title;
        }
        initTheme(d.theme);
    }).catch(function () {});
})();
