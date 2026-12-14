# End-to-end tests

Playwright specs that drive the real pages in `static/` against a stubbed
API. Nothing here needs Vault, guacd, Docker or a browser session: `serve.mjs`
serves the static tree over HTTP and every spec installs `lib/api.mjs`, which
answers `/api/*` from a small fixture address book (two named tenants and
twenty generic ones, two sessions, two recordings) and records every request
the page makes so a spec can assert on what was sent.

```sh
cd tests/e2e
npm ci
npx playwright install chromium   # once
npm test                          # all specs
npx playwright test specs/global-search.spec.mjs
npx playwright test --ui          # step through a spec
```

`PW_CHROMIUM=/path/to/chrome` runs against an already installed Chromium
instead of the one Playwright downloads. CI runs the suite in the `e2e` job.

One spec per change, named after the branch that introduced it:

| spec | pins |
|---|---|
| `tables-1710` | #252: no horizontal overflow at 1710px on Connections, Recordings and Reports, with short and with long unbreakable names |
| `connections-folder-filter` | #254: live filter box, ARIA tree, arrow keys, `f` shortcut |
| `role-nav` | no Settings list on the home page, the same one everywhere else, gated by role; Recordings link; approvals badge |
| `sessions-adhoc-modal` | #295: Sessions has no ad-hoc form or button of its own; the global button there opens the editor on Connections |
| `adhoc-button` | #295: search.js's Connect to a host beside the box on every search page, for poweruser and admin, in place on Connections and via `#adhoc` elsewhere; never for operator, viewer, signed out or on the login page; gone on expiry and logout; shown without Vault; API key confirmed first |
| `facet-filters` | shared facets narrow lists, persist, combine with search |
| `folder-display-name` | display name over the key, modal field round-trips |
| `themed-dialogs` | `rgConfirm`/`rgAlert` replace native dialogs; `rgSecret` shows a key shown once until Done |
| `global-search` | `/` opens the overlay on every signed-in page, folder view untouched; nothing on the login page, for anonymous or viewer callers, or from a previous login's cache |
| `search-under-modals` | a page modal (the ad-hoc editor included) covers the search box |
| `zero-click-fullscreen` | #257: same-tab iframe sized from the measured viewport |
| `connections-adhoc` | #295: Connect to a host opens the entry editor in ad-hoc mode (no name, Connect for Save, entry-only options hidden for non-admins), offers the caller's credential variable names, posts to `/api/addressbook/adhoc/connect` and never `/api/sessions`; ephemeral keypair; missing variable named; admin Save as entry keeps `$var` references; works without Vault and from `#adhoc`; no button for operators |
| `connections-home` | Recent (four names, back to an open window, end a session), folders open in place one at a time |
| `password-login` | first admin account, every step of a password sign-in, `?next=` stays on this server, My account (2FA, password), passwords on the Admin page |
| `sso-settings` | single sign-on on the Admin page: tested before used, errors, lock-out, old sign-in, locked by the config file |
| `file-download` | the file panel downloads whole files, piece by piece as guacd sends them; a refused download says so; files the session sends are saved |
| `session-paste` | pasting into a session: SSH shortcuts and panel button, no line break at the end, pasting off, RDP unchanged |
| `recordings-mp4` | #241: the mp4 button converts, shows progress and downloads; refused while live; hidden without server support |

The fixture suppresses the first-visit onboarding tour (`options.onboarding`
re-enables it) and defaults to the admin role; pass `role` to test gating.
