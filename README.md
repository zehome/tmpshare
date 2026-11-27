---
title: tmpshare — Temporary file, static site and revision sharing
subtitle: Single-binary Go server with resumable uploads, OIDC single sign-on, editable access policies and live update channels
eyebrow: tmpshare · reference
facts:
  - {label: Uploads, value: "curl PUT, multipart POST, resumable tus"}
  - {label: Access control, value: "Public, SSO users, private, optional password"}
  - {label: Live channel, value: "In-place revisions, SSE and long-poll on /ch/<key>"}
footer: tmpshare · documentation
---

# tmpshare — Temporary file, static site and revision sharing

`tmpshare` shares temporary files and unpacked static `.zip` sites from a single Go binary. Each share has an owner, an editable expiration lease, a visibility (`public`, `users`, or `private`), an optional password, an in-place revision counter, and a live update and companion data channel at `/ch/<key>`.

## Shell setup

Add these two helpers to `~/.bashrc` or `~/.zshrc`:

```sh
export TMPSHARE_URL="https://tmpshare.example.com"
export TMPSHARE_TOKEN="…"

tmpshare() {
  curl -T "$1" -H "X-Auth-Token: $TMPSHARE_TOKEN" \
    "$TMPSHARE_URL/u/$(basename "$1")"
}

tmpshare-rev() {
  curl -T "$2" -H "X-Auth-Token: $TMPSHARE_TOKEN" \
    "$TMPSHARE_URL/u/$1/$(basename "$2")"
}
```

Share a file and push a new revision to the same key:

```sh
tmpshare report.html                  # returns key, rev=1, url, url_named, channel_url
tmpshare-rev <key> report.html        # replaces the payload in place and increments rev
```

## Upload options and unpacked zip sites

Query parameters on `PUT /u/<name>`, form fields on `POST /`, and `tus` upload metadata accept the same options:

| Parameter | Values | Default | Description |
|---|---|---|---|
| `expires` | `30m`, `24h`, `7d`… | `DEFAULT_EXPIRES` (`168h`) | expiration lease capped at `MAX_EXPIRES` (`30d`) |
| `visibility` | `public`, `users`, `private` | `users` with OIDC, else `public` | who can access the share before any password check |
| `password` | string (or `X-Share-Password` header) | — | requires password unlock in addition to `visibility` |
| `unpack` | `1` or `true` | `false` | extracts a `.zip` archive and serves its pages inline under `/<key>/` |
| `channel` | `ro`, `rw` | `ro` | `rw` lets readers write companion files under `/ch/<key>/data/` |
| `replace` | existing `<key>` | — | updates `<key>` in place and increments `rev` |

Publish a `.zip` bundle (such as a `bm-md2html` document archive with attachments) as an inline website with reader feedback enabled:

```sh
curl -T review.zip -H "X-Auth-Token: $TMPSHARE_TOKEN" \
  "$TMPSHARE_URL/u/review.zip?unpack=1&channel=rw&expires=14d"
```

When every file in the archive sits under a single top-level directory, `tmpshare` strips that directory automatically. `GET /<key>?download=1` still downloads the original `.zip` file.

## Edit access, password and expiration

The owner and administrators can change visibility, password, expiration, and channel write permissions at any time in the web page or via `PATCH /api/<key>`:

```sh
curl -X PATCH -H "X-Auth-Token: $TMPSHARE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"expires":"14d","visibility":"public","password":"secret","channel":"rw"}' \
  "$TMPSHARE_URL/api/<key>"
```

Pass `"password": ""` to remove password protection. When a share has a password, browsers receive an unlock form at `POST /<key>/unlock` that sets a share-scoped `HttpOnly` cookie, and CLI clients pass `-H "X-Share-Password: secret"`.

## Update channel and companion data (`/ch/<key>`)

Every response served under `/<key>/` carries `ETag: "r<rev>"`, `X-Tmpshare-Rev: <rev>`, and `Link: </ch/<key>>; rel="tmpshare-channel"`. Access to `/ch/<key>` obeys the share's visibility and password rules.

| Endpoint | Method | Description |
|---|---|---|
| `/ch/<key>` | `GET` | JSON state (`rev`, `updated_at`, `expires_at`, `channel`, `data_rev`, and companion slot metadata) |
| `/ch/<key>?wait=<rev>` | `GET` | long-polls until `rev` exceeds `<rev>` (optional `timeout`, max `50s`) |
| `/ch/<key>?wait_data=<n>` | `GET` | long-polls until `data_rev` exceeds `<n>` |
| `/ch/<key>/events` | `GET` | Server-Sent Events stream emitting `state`, `revision`, and `data` |
| `/ch/<key>/data/<slot>` | `GET`, `PUT`, `DELETE` | reads, writes, or deletes a companion slot (`1 MiB` max, up to 16 slots per share) |

Companion slot writes increment `data_rev` without changing `rev`, so open browser tabs receive `event: data` without reloading the HTML document:

```sh
curl -T comments.yaml "$TMPSHARE_URL/ch/<key>/data/comments.yaml"
curl -sf "$TMPSHARE_URL/ch/<key>?wait_data=1"
```

## Single sign-on (OIDC)

`tmpshare` delegates web login to an OpenID Connect provider such as Keycloak. A claim in the ID token assigns the role:

- A user shares files, updates their own shares, and deletes them.
- An administrator also sees, updates, and deletes the shares of all users.

`UPLOAD_TOKEN` remains optional when OIDC is configured and grants the administrator role. Submitting `UPLOAD_TOKEN` in the web page exchanges it for an `HttpOnly` session cookie via `POST /auth`.

```sh
OIDC_ISSUER_URL=https://sso.example.com/realms/example
OIDC_CLIENT_ID=tmpshare
OIDC_CLIENT_SECRET=…
OIDC_USER_CLAIM=groups
OIDC_USER_VALUES=tmpshare-users
OIDC_ADMIN_CLAIM=groups
OIDC_ADMIN_VALUES=tmpshare-admins
OIDC_SCOPES="openid profile email"
OIDC_SESSION_TTL=12h
CONTENT_BASE_URL=https://files.example.com   # optional dedicated origin for served files
```

At least one of `OIDC_USER_VALUES` and `OIDC_ADMIN_VALUES` is required. Dotted paths such as `realm_access.roles` or `resource_access.tmpshare.roles` address nested claims.

Keycloak client settings:

- Client authentication on, standard flow on.
- Valid redirect URI: `<BASE_URL>/oidc/callback`.
- Valid post-logout redirect URI: `<BASE_URL>/`.
- Group Membership mapper writing the `groups` claim in the ID token.
