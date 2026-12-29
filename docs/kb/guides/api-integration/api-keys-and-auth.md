---
title: API keys, admin auth, and keeping secrets out of your config
summary: Legacy apiKeys grant full access; scoped keys and an admin account with TOTP limit what a client can reach; auth hooks chain policies, and authFile grants limit keys by hook.
category: guides
tags: [security, api-keys, auth, admin, totp, recovery-codes, sessions, csrf, secrets, env, access-control, permissions, rate-limit, users, authfile, anonymous, grants, roles, grant-hooks, source-ip, tailcat, lan, no-capture, skip-capture, hash, sha256]
config_keys: [apiKeys, auth, grants, macros, peers.*.apiKey, peers.*.enablePassthroughAuth, models.*.env, models.*.disablePassthroughAuth, ui.session, ui.session.ttl, ui.session.maxLifetime, ui.session.secret, store.path]
updated: 2026-12-18
---

# API keys, admin auth, and keeping secrets out of your config

llama-swap has two ways to authenticate a client, and they are independent:

- **`apiKeys`** — the original list of static keys. Every key in it has full
  access to everything the proxy served before, and nothing else. Still
  supported, still all-or-nothing.
- **An admin account with scoped API keys** — sign in once, then create keys
  limited to specific models, optionally protected by TOTP. Admin state lives
  in its own database, not in your config file.

Secrets stay out of the config either way; see
[Keep the keys out of the file](#keep-the-keys-out-of-the-file).

## Requiring a key

By default llama-swap allows requests without credentials. To require a key
for API requests, add `apiKeys`:

```yaml
apiKeys:
  - "sk-hunter2"
```

API clients may present it as `Authorization: Bearer <key>`, `x-api-key: <key>`, or
the password in HTTP Basic.

Open `/ui/` and enter your API key in the sign-in form. Your password manager
can fill the key as a password. The browser keeps an encrypted session cookie.
llama-swap checks the key against the current config on each request. If the
key is removed, sign in again. The UI can load its sign-in page and static
assets before authentication. If sign-in reports too many attempts, wait a
moment and try again.

A session ends once it goes unused for a week, and 30 days after sign-in at
the latest. Loading the UI, clicking or typing in it renews the session, at
most once a minute; requests a page makes in the background do not, so a tab
left open still signs out, and its live log and event views stop then too.
Working only in an upstream's own web UI through llama-swap, such as ComfyUI
or llama-server's, doesn't renew it either. While someone is using the UI,
its live log and event views reconnect about once per `ttl`, which briefly
refreshes the page they are on; with a short `ttl` that happens often. A
restart signs everyone out, unless `ui.session.secret` is set:

```yaml
ui:
  session:
    ttl: 168h                                 # idle timeout; 0s for none
    maxLifetime: 720h                         # from sign-in; 0s for no cap
    secret: "${env.LLAMA_SWAP_UI_SECRET}"     # 32+ characters
```

`ttl` and `maxLifetime` are `0s` or at least `5m`, and a bare `0` without a
unit is refused. When both are set, `maxLifetime` can't be shorter than
`ttl`, including the 168h default, so `maxLifetime: 24h` on its own is
refused: set a `ttl` of 24h or less with it. A `secret` that is set but
empty, such as an env macro whose variable is empty, is an error rather than
no secret; keep the macro in quotes as above, since unquoted an empty value
reads as no secret at all. Instances with the same secret and keys share a
sign-in when the browser reaches them at the same host name and path, such
as behind one load balancer, since the cookie belongs to that host and the
UI's path. Lowering `ttl` or `maxLifetime` applies to sessions already
signed in: one ends once unused for the new `ttl`, or the new `maxLifetime`
after sign-in.

The sign-out button at the bottom of the sidebar ends the session in that
browser. Close the UI's other tabs first: one renewing the session at that
moment can sign the browser back in, and if one did, sign out again.
Sessions are not stored on the server, so sign-out can't end a copy of the
cookie taken earlier, which lasts until it expires, or, with both `ttl` and
`maxLifetime` at `0s`, until the secret or the key changes. To end every
session, change `secret` (or restart without one); to end one key's
sessions, remove the key.

Generate a real one:

```console
$ printf "sk-%s\n" "$(head -c 48 /dev/urandom | base64)"
```

Multiple keys are allowed, which is how you rotate without downtime: add the
new key, move clients over, remove the old one.

All keys in the list are equivalent: no per-key model limits, expiry,
last-used timestamp, or rate limit. The one thing they cannot reach is the
admin API — `/api/admin/*` always needs an admin session.

**That is the risk of staying on `apiKeys`.** Each entry is a credential for
the whole proxy: it reaches the UI, the ops endpoints and every model, it
carries no name to tell clients apart, and revoking it means editing the config
and reloading (or waiting for `-watch-config` to notice). Create a scoped key
per client instead and drop the legacy list once clients have moved over —
removing the last `apiKeys` entry does not reopen the proxy, because a scoped
key still counts as configured.

Every key in `apiKeys` also has full access via the hook chain. To limit a key to some models, or
keep it out of the web UI, use an [`authFile`](#keys-with-limited-access-authfile).
llama-swap has no per-key rate limiting or user accounts; put a reverse proxy
or API gateway in front of it when you need those.

**`apiKeys` is not a substitute for a firewall.** llama-swap starts processes
on your machine. Do not expose it to the internet on the strength of a bearer
token alone.

## The admin account

The admin account is what creates scoped keys, enrols two-factor
authentication, and edits the config from the UI. It has no representation in
`config.yaml` at all.

### Set up the first admin

On the first start with no admin account, llama-swap generates a **setup
token**, prints it once to the proxy log as a clearly marked line, and keeps it
in memory only. Open the UI:

```
http://localhost:8080/ui/#/admin
```

With no admin account the Admin page renders the setup form; afterwards it
renders the login form, and once you are signed in, the Security, API Keys and
Config tabs. The sidebar shows an Admin entry only while signed in.

Scripted setup:

```console
$ curl -i -X POST http://localhost:8080/api/admin/setup \
    -H 'Content-Type: application/json' \
    -d '{"token":"<token from the log>","username":"admin","password":"correct-horse-battery"}'
HTTP/1.1 201 Created
Set-Cookie: llama_swap_session=...
{"username":"admin","twoFactorEnabled":false}
```

- The token is valid **until it is used or llama-swap restarts**. It is never
  written to disk, and a restart before setup prints a new one — a token copied
  from an earlier run is 401.
- 409 means an admin already exists. 400 means the username or password was
  rejected: the username is trimmed, at most 64 bytes, and may not contain
  control characters; the password must be 12–1024 bytes.
- Repeated failures are throttled per IP: 429 with a `Retry-After` header. The
  same throttle guards login, password change and 2FA confirmation.

Creating an admin account also locks the proxy down — anonymous callers are
refused from then on. See [Who can reach what](#who-can-reach-what).

### Signing in

```console
$ curl -i -c /tmp/swap.cookies -X POST http://localhost:8080/api/admin/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"correct-horse-battery"}'
HTTP/1.1 200 OK
Set-Cookie: llama_swap_session=...
{"username":"admin","twoFactorEnabled":false}
```

The cookie is the session: `-c` stores it, `-b` sends it. A session lives 12
hours after its last request and at most 7 days after it was created. With
two-factor enabled, add the code:

```console
$ curl -i -c /tmp/swap.cookies -X POST http://localhost:8080/api/admin/login \
    -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"correct-horse-battery","code":"123456"}'
```

A correct password with no code gets 401 with `"totpRequired":true` in the body,
so a client knows to prompt for the code instead of reporting bad credentials.

Cookie-authenticated requests that change state (POST, PUT, PATCH, DELETE) must
also carry the CSRF header, on every route:

```console
$ curl -i -b /tmp/swap.cookies -X POST http://localhost:8080/api/admin/logout \
    -H 'X-Requested-With: llama-swap'
HTTP/1.1 204 No Content
```

Without it the request is refused with 403 `{"error":"missing CSRF header"}`.
The web UI sends it on every unsafe fetch; curl and scripts have to add it
themselves. Requests authenticated by an API key do not need it — the header is
what stops a browser page from riding your session cookie.

Other session endpoints:

- `GET /api/admin/session` — `{"setupRequired","authenticated","username","twoFactorEnabled"}`,
  needs no session. This is what decides between the setup and login forms.
- `POST /api/admin/password` — `{"currentPassword","newPassword"}` → 204, and
  every *other* session is revoked.
- `POST /api/admin/logout` — 204, clears the cookie.

### Two-factor authentication

Optional, and off until you enrol. `begin` returns a secret and an
`otpauth://` URI for an authenticator app:

```console
$ curl -s -b /tmp/swap.cookies -X POST http://localhost:8080/api/admin/2fa/begin
{"secret":"JBSWY3DPEHPK3PXP","otpauthUri":"otpauth://totp/llama-swap:admin?secret=JBSWY3DPEHPK3PXP&issuer=llama-swap&algorithm=SHA1&digits=6&period=30"}
```

Confirm with a code the app produces for that secret:

```console
$ curl -s -b /tmp/swap.cookies -X POST http://localhost:8080/api/admin/2fa/confirm \
    -H 'Content-Type: application/json' \
    -H 'X-Requested-With: llama-swap' \
    -d '{"code":"123456"}'
{"recoveryCodes":["4K7QP-2M9XR","..."]}
```

- 2FA is enabled only when `confirm` succeeds. `begin` on an account that
  already has it enabled, or `confirm` without a preceding `begin`, is 409.
- The eight recovery codes are shown **once** and each is good for **one**
  sign-in. They are stored hashed, so llama-swap cannot show them again.
- Anywhere a code is asked for, a TOTP code or a recovery code will do. Codes
  are RFC 6238, SHA1, 6 digits, 30-second steps; a step that was already used
  is refused, so the same code cannot be replayed.
- The TOTP secret is stored in plaintext in the auth database, because it has
  to be read to verify codes. Anyone who can read that file can mint valid
  codes for your account — treat it as a credential.

Disabling 2FA needs the password **and** a code, so a stolen session alone is
not enough:

```console
$ curl -i -b /tmp/swap.cookies -X POST http://localhost:8080/api/admin/2fa/disable \
    -H 'Content-Type: application/json' \
    -H 'X-Requested-With: llama-swap' \
    -d '{"password":"correct-horse-battery","code":"4K7QP-2M9XR"}'
HTTP/1.1 204 No Content
```

That clears the secret and deletes every recovery code.

### Lost the authenticator

Use a recovery code: sign in with it in place of the TOTP code. Each works
once, so count how many you have left.

If the codes are gone too, reset the admin account from the command line:

```console
$ llama-swap -reset-admin -config /path/to/config.yaml
```

`-reset-admin` loads the config, deletes the admin account, the recovery codes
and every session, prints a one-line confirmation and exits 0. **API keys are
kept.** It has to point at the same auth database the proxy uses, so pass the
same `-config` (or `-config-dir`) you run llama-swap with. Start llama-swap
again and run setup with the new setup token from `llama-swap-admin-setup-token` next to the auth database (mode 0600; the path is printed in the startup log).

## Scoped API keys

Created in the Admin page's **API Keys** tab, or over the API. A key is bound
to a list of models and can be revoked the moment you stop trusting it.

```console
$ curl -i -b /tmp/swap.cookies -X POST http://localhost:8080/api/admin/keys \
    -H 'Content-Type: application/json' \
    -H 'X-Requested-With: llama-swap' \
    -d '{"name":"laptop","models":["qwen3-coder-30b"]}'
HTTP/1.1 201 Created
{"key":"sk-ls-...","id":"...","name":"laptop","prefix":"sk-ls-Ab3dE",
 "models":["qwen3-coder-30b"],"createdAt":"...","lastUsedAt":null,
 "revokedAt":null,"active":true}
```

- `models` takes model IDs, aliases, selector IDs, or `*` **alone** for every
  model. `*` mixed with other entries, an empty list, an unknown name, or a
  key name that is blank or longer than 64 characters is 400 — both the name
  and the models are validated against the config the instance is running.
- `key` is the plaintext, returned **once** and never again. The database keeps
  only a hash; the list shows `prefix`, the first 12 characters, for telling
  keys apart. Copy it somewhere safe before closing the response.
- Revoke with `DELETE /api/admin/keys/{id}` → 204. It takes effect
  immediately, with no reload: the next request with that key is 403. An
  unknown or already revoked id is 404, so a revocation is never silently a
  no-op.
- `GET /api/admin/keys` lists everything with `createdAt`, `lastUsedAt`,
  `revokedAt` and `active`. Revoked keys stay in the list; `lastUsedAt` is
  refreshed at most once a minute per key.

Revoking, with the `id` from the list:

```console
$ curl -i -b /tmp/swap.cookies -X DELETE http://localhost:8080/api/admin/keys/<id> \
    -H 'X-Requested-With: llama-swap'
HTTP/1.1 204 No Content
```

Using one:

```console
$ curl -i http://localhost:8080/v1/chat/completions \
    -H 'Authorization: Bearer sk-ls-...' \
    -H 'Content-Type: application/json' \
    -d '{"model":"qwen3-coder-30b","messages":[{"role":"user","content":"hi"}]}'
HTTP/1.1 200 OK

$ curl -i http://localhost:8080/v1/chat/completions \
    -H 'Authorization: Bearer sk-ls-...' \
    -H 'Content-Type: application/json' \
    -d '{"model":"gpt-oss-120b","messages":[{"role":"user","content":"hi"}]}'
HTTP/1.1 403 Forbidden
{"error":"..."}
```

### What a scoped key can reach

Only the model routes, plus `/v1/models` (and `/models`) filtered to the models
the key is allowed. Everything else — the UI, `/metrics`, `/logs`, `/api/mcp`,
the rest of `/api/*` — answers 403. Scoped keys cannot manage keys, 2FA or the
config: that needs an admin session.

A model is allowed when `*` is in the key's list, when the requested name is in
the list, or when the model's base model is in the list (so a key for a
`setParamsByID` alias covers the model it points at). The name that is checked
is the one the client asked for, **before** profiles, selectors and rewrites
run. A request naming no model, or one that cannot be resolved, is 403.

### Selectors and profiles

Both rewrite the model after the check, so the allowed list is about the names
clients send, not the models that end up running:

- **Selectors.** Allowing a selector name (say `auto`) permits its routed
  targets through the internal sub-requests, so one entry covers the whole
  group. The reverse does not hold: a key listing only `auto`'s targets still
  gets 403 when a client asks for `auto`.
- **Profiles.** A key allowed `m1` gets whatever the active profile pins `m1`
  to — the pin decides the real model, and the key's access follows it. A key
  listing only the pin's *target* gets 403 for `m1`, because that is not the
  name it was allowed.

So a key limited to a stable name can reach different hardware depending on
which profile is active, and a key limited to `auto` can reach models that are
not in its list. List the names your clients actually send, and see
`guides/routing/profiles-and-selectors` for how the rewriting works.

## Who can reach what

Authentication is enforced as soon as **any** of these is true: `apiKeys` is
non-empty, at least one scoped key exists (revoked ones count), or an admin
account exists. With none of them, only the admin API is protected — the
default for a fresh instance.

| route class | routes | anonymous | legacy `apiKeys` | scoped key | admin session |
| --- | --- | --- | --- | --- | --- |
| public | `/health`, `/wol-health`, `/`, `/favicon.ico`, the UI manifest and its icons, `GET /api/admin/session`, `POST /api/admin/setup`, `POST /api/admin/login` | allow | allow | allow | allow |
| UI | `GET /ui/*` | allow while nothing is configured, and again once an admin account exists so the login form can load; otherwise 401 | allow | 403 | allow |
| admin API | `/api/admin/*` (everything not in the public row) | 401 | 403 | 403 | allow |
| ops | `/api/*` (non-admin), `/logs`, `/logs/stream*`, `/metrics`, `/unload`, `/running`, `/api/mcp`, `/comfyui*`, `/audiocpp*` | allow while nothing is configured; otherwise 401 | allow | 403 | allow |
| model requests | the model-dispatched routes (`/v1/chat/completions`, `/v1/responses`, `/v1/completions`, `/v1/embeddings`, `/v1/images/*`, `/v1/audio/*`, `/rerank`, `/sdapi/*`, `/infill`, …) and `/upstream/*` | allow while nothing is configured; otherwise 401 | allow | allowed models only; otherwise 403 | allow |
| listings | `GET /v1/models`, `GET /models` | allow while nothing is configured; otherwise 401 | allow, full list | allow, filtered to allowed models | allow, full list |

- 401 bodies are `{"error":"..."}`. `WWW-Authenticate: Basic realm="llama-swap"`
  is added on the ops and model classes only, never on the admin API or the UI.
  Once an admin account exists it is dropped there too: the only credential
  the admin accepts is the session cookie, which a Basic challenge cannot
  produce, so the rejection reads `unauthorized: admin login required` and the
  web UI shows the login form instead of a browser credential dialog. The
  challenge remains while a deployment relies on legacy `apiKeys` alone.
- The web UI is gated as a whole: with an admin account configured, an
  unauthenticated browser gets the login form (or the first-run setup form)
  and nothing else. The SPA bundle itself is still served so the form can
  load, but every route, model and ops call it makes answers 401 until the
  session exists.
- 403 bodies are `{"error":"..."}`.
- An unsafe method (POST, PUT, PATCH, DELETE) authenticated by the session
  cookie needs `X-Requested-With: llama-swap` on any of these classes.
- `/upstream/<model>/...` reads the model out of the path, so the same
  allowed-model rule applies there.
- `GET /api/models/launch/<model>` is stricter than the ops class: it returns
  the model's command line and `env`, which can contain credentials, so it
  requires the admin session even when a legacy `apiKeys` key would pass the
  ops gate. The response is served with `Cache-Control: no-store`.

## Where the admin state lives

The admin account, recovery codes, sessions and scoped keys live in a SQLite
auth database, opened separately from the activity store:

- `store.path` is set → the same file as your activity logs, opened as a second
  handle in WAL mode.
- Otherwise → `llama-swap-auth.db` next to your `-config` file, or inside
  `-config-dir` when that is the only source given.
- If that file cannot be opened, llama-swap logs a warning and keeps admin
  state in memory: setup, login and keys all work, but the admin account, keys
  and sessions are gone on restart, and a new setup token is written each time to `llama-swap-admin-setup-token` (mode 0600) beside the auth database
  (the in-memory store starts out with no admin).

The store is opened once at startup and reused across config reloads, so
editing the config does not log you out. No config key controls any of this:
deleting the auth database is a full reset of admin state, while
`-reset-admin` drops the admin account, the recovery codes and the sessions
and keeps the API keys.

## Editing the config from the admin API

The Admin page's **Config** tab is these three endpoints:

- `GET /api/admin/config` → `{"files":[{"path","kind","hash","content"}]}`, one
  entry per config source (`kind` is `config` for `-config`, `dir` for a file
  merged from `-config-dir`), read fresh from disk with the sha256 of its
  content.
- `POST /api/admin/config/validate` — `{"path","content"}` →
  `{"valid":true,"models":N,"peers":M}`, or 400 with the loader's message. It
  validates the merged config with your new content in memory; nothing is
  written.
- `PUT /api/admin/config` — `{"path","content","expectedHash"}` →
  `{"hash":"<new>","reloading":true}`. `path` must be one of the loaded
  sources. If the file's current hash is not `expectedHash` the write is
  refused with 409 `{"error":"file changed on disk; reload and merge"}`, so an
  editor saving at the same time cannot be silently overwritten.

A successful `PUT` writes atomically (temp file, fsync, rename), copies the
original to `<file>.bak` — one backup, overwritten on the next save — and then
reloads. Reload is the same path `-watch-config` uses: llama-swap rebuilds its
server and **stops the model processes that are running**, so the next request
cold-starts them. Saving a config is not a no-op; do it when a brief stop is
acceptable.

## When it goes wrong

| what you see | why | what to do |
| --- | --- | --- |
| every `/api/*` request suddenly 401s after you set up the admin account | creating an admin account turns enforcement on; anonymous callers lose access | give clients a scoped key, or sign in for the UI, or keep the account unconfigured on an instance that is not exposed |
| 403 on a model you expected a scoped key to reach | the requested name is not in `models` and is not its base model | add the exact name, or `*`; check `GET /api/admin/keys` |
| 403 with a key that worked a minute ago | a scoped key was revoked — revocation is immediate, no reload — or the entry was removed from `apiKeys` and the config reloaded | look for `revokedAt` in `GET /api/admin/keys`; for a legacy key, check the log for the reload |
| 403 on `/metrics`, `/logs`, `/api/mcp`, other `/api/*` with a scoped key | scoped keys only reach model routes and the filtered listings | use an admin session, or a legacy key, for ops routes |
| 403 `{"error":"missing CSRF header"}` | a cookie-authenticated POST/PUT/DELETE without `X-Requested-With: llama-swap` | add the header; API-key requests never need it |
| 401 from `POST /api/admin/setup` | the token is wrong, or it is from a previous run | restart and copy the current token from the log |
| 409 from `POST /api/admin/setup` | an admin account already exists | sign in, or `-reset-admin` if the password is lost |
| 429 with `Retry-After` | throttle: five failed attempts from one IP lock it for a minute, doubling to 15 minutes; 100 failures across all IPs lock everything for a minute | wait it out |
| a selector or pin name is 403 for a key that lists its target | the check uses the name the client sent, before rewriting | list the name the client sends (the selector or pin), not its target |
| 2FA codes are rejected and the phone is gone | the authenticator, not llama-swap, holds the secret | use a recovery code; if those are gone, `-reset-admin` |
| setup is required on every start | the auth database could not be opened, so state is in memory | fix the path or its permissions; the warning in the log says which file failed |

## The auth chain

`auth` is the longer form of `apiKeys`. It is an ordered list of hooks.
llama-swap runs them in order until one allows the request. If none does,
the request gets a `401`.

```yaml
auth:
  - use: apiKeys
    settings:
      keys: ["${env.LLAMA_SWAP_KEY}"]
```

The hooks:

- `apiKeys`: allows a request whose key is in `settings.keys`, with full
  access.
- `authFile`: allows a request whose key is in a separate YAML file, with
  that key's grants. See below.
- `allow`: allows every request, with full access. It must be the last hook.
  On its own it is the same as setting no auth at all.
- `anonymous`: allows a request with no `Authorization` or `x-api-key`
  header, with only `settings.grants` (none if left out). A request that
  sends either header, even empty or with a wrong key, is not anonymous: it
  gets a 401 if no other hook accepts it.

To let requests without a key use one model while keys keep their own access:

```yaml
auth:
  - use: authFile
    settings:
      path: /etc/llama-swap/auth.yaml
  - use: anonymous
    settings:
      grants: [inference, {model: small-model}]
```

`anonymous` without `operator` can't use the web UI, so the UI still asks for
a key. With no grants, anonymous requests get a 403 everywhere unless a grant
hook adds some, for example `tailcatNode` for clients on the Tailcat listener.

**Warning: check your `grants` list before adding `anonymous`.** Grant hooks
also apply to anonymous requests. With a `sourceIP` hook that grants
`operator`, anyone in that range can then use the web UI and unload models
without a key. To keep such a grant for keyed requests, use a `rules` hook
that also needs a key name: `sourceIP(192.168.1.0/24) & keyName(*)`.

`apiKeys: [...]` at the top level means exactly the same as an `auth` list
with one `apiKeys` hook. You can't set both: config loading fails with
`apiKeys and auth cannot both be set`. With neither, every request is
allowed.

With `-config-dir`, `auth` lists from several files are joined in filename
order. So an `allow` in an early file followed by hooks in a later one fails
with `must be the last hook`.

Set `logLevel: debug` to see which hook allowed, denied or passed each
request, and the name of the `authFile` key that was used. Refused requests
are logged at info level.

A refused key moves on to the next hook. **Don't put `allow` after
`apiKeys` or `authFile`**: a wrong or revoked key would then get full access.

## Keys with limited access: authFile

`authFile` reads keys from their own file. Each key gets grants that say what
it may do. The file is re-read when it changes, so you can add and revoke keys
without a config reload, and running models keep running.

```yaml
# config.yaml
auth:
  - use: authFile
    settings:
      path: /etc/llama-swap/auth.yaml   # must be absolute
  - use: apiKeys                         # optional: still works if the file breaks
    settings:
      keys: ["${env.ADMIN_KEY}"]
```

```yaml
# /etc/llama-swap/auth.yaml
roles:
  - name: chat
    grants:
      - inference
      - model: "qwen**"
  - name: admin
    grants:
      - inference
      - operator
      - upstream
      - model: "**"

keys:
  - name: laptop
    # the hash of the key sk-laptop-..., see Hashed keys below
    key: sha256:e1cdd657f6ab8a651e522c5c778af8b584b32f3a4bebd49bdec10d7f5fbc0ee9
    roles: [chat]
  - name: assistant
    key: sk-assistant-...
    roles: [chat]
    grants:
      - model: "openrouter/deepseek-*"
  - name: ops
    key: sk-ops-...
    roles: [admin]
```

A key's grants are its own `grants` plus those of every role in `roles`.
Grants only add: a key can never have less than its roles.

| Grant | Allows |
|---|---|
| `inference` | the model endpoints (`/v1/chat/completions`, `/v1/embeddings`, ...) and `/v1/models` |
| `model: <pattern>` | using the models the pattern matches, through `inference` or `upstream` |
| `upstream` | `/upstream/<model>/`, `/comfyui/` and `/audiocpp/` |
| `operator` | the web UI, `/api/*`, `/logs`, `/metrics`, `/running` and `/unload`, for every model |
| `allowHeaderFlag: <pattern>` | sending the `x-llama-swap-<flag>` headers the pattern matches (see [grant hooks](#extra-grants-by-request-grants)) |
| `skipCapture` | nothing extra: the key's requests and responses are never stored as captures |

- There is no grant for everything. Full access is `inference`,
  `operator`, `upstream` and `model: "**"`, plus `allowHeaderFlag: "*"` if
  the key should send header flags. The old `root` grant was removed and
  llama-swap won't start with it.
- `inference` and `upstream` do nothing without a `model` grant. `/v1/models`
  lists only the models the key's `model` grants match.
- In a `model` pattern, `*` matches within one `/`-separated part and `**`
  across parts. It is checked against the model's real ID after aliases,
  selectors and profiles are applied. Peer models are checked as
  `<peer>/<model>`. `qwen*` matches `qwen-7b` but not `gpu-box/qwen-7b`.
- Signing in to the web UI needs `operator`. The sign-in form refuses other
  keys with "Access denied".
- The Playground in the web UI needs `operator`, `inference` and a `model`
  grant.
- Every `name` is required, unique within its list, and may use letters,
  digits, `.`, `_` and `-`. The key's name, never the key, is what the logs
  show.
- `key` is the key as clients send it, or [its hash](#hashed-keys).
  `${env.*}` is not expanded. A key that contains `:` is written as
  `plain:<key>`, e.g. `plain:abc:def` for `abc:def`.
- Keep the file readable only by llama-swap, e.g. `chmod 600`. Even with
  hashes, it says which keys exist and what each may do.

### Hashed keys

`key` takes `sha256:` and the key's SHA-256 in hex in place of the key, so
the file holds no key. Clients still send the key itself.

```sh
KEY="sk-$(head -c 48 /dev/urandom | base64)"    # give this to the client
printf %s "$KEY" | openssl dgst -sha256 -r | sed 's/^/sha256:/; s/ .*//'
```

The second line prints the `key` value. What goes wrong:

- **Use `printf %s`, not `echo`.** `echo` adds a newline, so the hash is of
  a different key and the key is refused with a 401.
- **Generate keys; don't choose them.** A hash only hides a key that can't
  be guessed: anyone who can read the file can test guesses against it
  without ever contacting llama-swap.
- **Hashing an unset `$KEY`** gives the hash of an empty key, or with `echo`
  of a lone newline. Either makes the file invalid.
- **Keep the `sha256:` prefix.** Without it, the hash is taken as a plain
  key: the real key is refused, and the hash works as a key.

When the file changes:

- **At startup**, a missing or invalid file is an error and llama-swap does
  not start.
- **While running**, a change is picked up within about 2 seconds. If the new
  file is missing or invalid, a warning is logged and **every key in it is
  refused** until it is fixed. The warning gives the line, not the text, so
  a key in the wrong place stays out of the log. The last good keys are not kept, so a key you
  just removed can't keep working. Hooks after `authFile`, like the `apiKeys`
  above, still run.

Any of these makes the file invalid: an unknown field or grant, a key or
role without a name, a duplicate name or key (also between a key and its
hash), a `key` whose part before the first `:` isn't `sha256` or `plain`, a
`sha256:` key that isn't 64 hex digits or is the hash of an empty key, a
role without grants, a key with no grants from either `grants` or `roles`,
or a role name that doesn't exist. `keys: []` is valid and lets no key in.

What the errors mean:

- `401 unauthorized`: the key is not in the file, or the file is invalid.
  Look for the warning in the log.
- `403 forbidden: inference not granted` (or `upstream`, `operator`): the
  key is valid but lacks that grant.
- `403 forbidden: model not allowed: <id>`: no `model` grant matches `<id>`.
  For a peer model, the pattern must include the peer name.

## Extra grants by request: grants

The top-level `grants` list adds grants to a request that `auth` already
let in, based on what is true of it: where it came from, which key it used,
or a header. Every hook runs, and each one that matches adds its `grants`.
Grant hooks never let in a request that `auth` refused.

```yaml
grants:
  # the LAN may use the web UI
  - use: sourceIP
    settings:
      cidrs: ["192.168.1.0/24", "fd00::/8"]
    grants: [operator]

  # CI keys may opt out of captures
  - use: keyName
    settings:
      names: ["ci-*"]
    grants:
      - allowHeaderFlag: no-capture

  # set by a trusted proxy, see the warning below
  - use: header
    settings:
      name: X-Team
      values: [research]          # omit to match any value
    grants:
      - model: "research/**"

  # several conditions together; each rule has its own grants
  - use: rules
    settings:
      rules:
        - when: "sourceIP(10.0.0.0/8) & (keyName(ci-*) | header(X-CI, yes))"
          grants: [inference, {model: "**"}]
```

- `sourceIP` checks the address of the direct connection.
  `X-Forwarded-For` is ignored, so behind a reverse proxy every request
  comes from the proxy's address.
- `keyName` matches the name of the `authFile` key that let the request in.
  `*` matches any run of characters. `apiKeys` and `allow` name no key, so it
  never matches their requests.
- `tailcatNode` matches requests that came over the
  [Tailcat](../operations/tailcat.md) listener from one of `nodes`, the
  client node keys `tailcat printpub` shows. `"*"` matches any Tailcat
  client. Tailcat is only the transport: the `auth` chain must still let the
  request in, with a key or through `anonymous`.
- `header` matches when the header is present, or when one of its values
  equals one of `values` exactly. `Host` works too. Header values are
  hidden in the config the MCP tools show.
- `rules` has no `grants` of its own. In each rule, `when` combines the same
  conditions with `&` (and), `|` (or) and parentheses. Arguments are plain
  text. Quote one with `"..."` when it holds `,`, `(`, `)` or `"`. There is
  no "not".
- `grants` use the `authFile` syntax.
- `apiKeys` and `allow` give full access (`inference`, `operator`,
  `upstream`, `model: "**"`, `allowHeaderFlag: "*"`), so grant hooks only
  matter for them when they add `skipCapture`. Otherwise use them with
  `authFile`.

**Warning: clients choose their own headers.** Anyone who can reach
llama-swap can send `X-Team: research`. Use `header` only when a proxy in
front of llama-swap sets or strips that header, and keep llama-swap off any
other network path.

### Header flags

A request can change how llama-swap handles it with a
`x-llama-swap-<flag>` header, but only with the `allowHeaderFlag` grant for
that flag. Without the grant, the header is removed before the request is
forwarded to a model or peer. `allowHeaderFlag: "*"`
allows every flag. `apiKeys` and `allow` give it.

| Header | Effect |
|---|---|
| `x-llama-swap-no-capture: true` | the request and response are not stored as a capture |

To skip captures without the client sending a header, grant `skipCapture`
instead. `apiKeys` and `allow` don't give it, so they keep capturing unless
a grant hook adds it. This one matches `authFile` keys named `ci-*`;
`apiKeys` and `allow` requests have no key name, so use `sourceIP` for
them:

```yaml
grants:
  - use: keyName
    settings:
      names: ["ci-*"]
    grants: [skipCapture]
```

The web UI sends `x-llama-swap-no-capture` on its inference requests when
**Settings > Privacy > Incognito** is on. A skipped capture is logged at
debug level.

A granted flag is forwarded to [peers](../connectivity/remote-peers.md), but each
peer decides with its own grants for the key it receives. A peer that runs
an older llama-swap, or gives that key no `allowHeaderFlag` grant, still
stores its own capture.

What goes wrong:

- **llama-swap won't start**: a bad CIDR, a `tailcatNode` entry that isn't a
  full `nodekey:` (lowercase hex), an unknown condition in `when`,
  the removed `root` grant, a hook without `grants`, or `grants` on a `rules`
  hook. The error gives the hook's position, e.g.
  `grants[1] (rules): settings.rules[0].when: col 12: ...`.
- **A grant doesn't apply**: check `sourceIP` against the address llama-swap
  sees, which is in the log line of an unauthorized request. Debug logs show
  `grants[0]:sourceIP: match ...` for every match.

## Basic auth is refused on cross-site requests

Browsers may automatically attach cached HTTP Basic credentials to requests.
llama-swap rejects Basic-authenticated requests that browser fetch metadata
marks cross-origin, or whose `Origin` host differs from `Host` on a
non-GET request from a browser without fetch metadata.

Bearer and `x-api-key` credentials are not affected, nor are non-browser
clients. If a browser app on another origin gets that 403, have it send
`Authorization: Bearer <key>` instead of relying on the browser's Basic login.

## Keep the keys out of the file

Use env macros so the config itself is safe to commit:

```yaml
apiKeys:
  - "${env.LLAMA_SWAP_KEY}"
  - "${env.LLAMA_SWAP_KEY_ROTATE}"
```

`${env.VAR}` is substituted before anything else. **If the variable is not set,
config loading fails with an error** — which is what you want. A typo becomes a
startup failure rather than an instance running with an empty key list.

The same applies anywhere a secret appears:

```yaml
peers:
  openrouter:
    proxy: https://openrouter.ai/api
    apiKey: ${env.OPENROUTER_API_KEY}
    models: [z-ai/glm-4.7, moonshotai/kimi-k2-0905]

models:
  hf-model:
    env:
      - "HF_TOKEN=${env.HF_TOKEN}"
    cmd: llama-server --port ${PORT} -hf some/repo
```

## How peer keys are used

`peers.*.apiKey` is injected into outgoing requests to that peer, as **both**
`Authorization: Bearer <key>` and `x-api-key: <key>`. Leave it blank and no key
is added. It accepts a macro, so use `${env.*}`.

This is the key llama-swap presents *to* the peer. It is unrelated to the
`apiKeys` clients present *to* llama-swap, and to the scoped keys above.

## Client keys sent upstream

The `Authorization` and `x-api-key` headers a client sends to llama-swap are
**stripped before a request goes to a peer**, so a peer never sees the key
for your llama-swap. To forward them, for example when the peer checks the
same keys:

```yaml
peers:
  gpu-box:
    proxy: http://gpu-box:8080
    enablePassthroughAuth: true
```

**This is dangerous.** Every client key, including full-access ones, is sent
to the peer and anyone who can read its logs or traffic. Never enable it for
a third-party API. A peer `apiKey`, when set, still replaces the forwarded
headers.

Local models get the client's headers by default, which some upstreams (such
as `llama-server --api-key`) rely on. To strip them for one model:

```yaml
models:
  qwen:
    cmd: llama-server --port ${PORT} -m qwen.gguf
    disablePassthroughAuth: true
```

If a peer starts answering `401` after upgrading, it was relying on the
client's key: set its `apiKey`, or `enablePassthroughAuth: true` if you
trust it.

## What ends up in your config file

Worth being aware of, because config files get pasted into issues and chats:

- `apiKeys` — literal keys, unless you used env macros
- `peers.*.apiKey` — literal peer keys, same
- `models.*.env` — literal `NAME=value` pairs
- `models.*.cmd` / `cmdStop` — full command lines, which often carry
  `--api-key` flags and absolute paths
- `macros` — **after** env substitution has already run

That last one is the non-obvious one: a macro like
`llama: "llama-server --api-key ${env.KEY}"` holds the resolved secret once the
config is loaded.

Before sharing a config, strip those. Redact rather than delete so the shape of
the problem survives. The admin account, sessions, recovery codes and scoped
keys are not in the config at all — but the auth database holds them, so treat
that file as a secret too.

## Related

- `reference/config/apiKeys`, `reference/config/peers`
- `guides/configuration/macros` — how env macros resolve
- `guides/routing/profiles-and-selectors` — what profiles and selectors do to a model name
- `guides/api-integration/mcp-endpoint` — the MCP endpoint is an ops route, so scoped keys cannot reach it
