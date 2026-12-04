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

Add these helpers to `~/.bashrc` or `~/.zshrc`:

```sh
export TMPSHARE_URL="https://tmpshare.example.com"
export TMPSHARE_TOKEN="…"

tmpshare() {
  local file="" exp="" vis="" pw="" ch="" unpack="" q name
  local -a hdrs=(-H "X-Auth-Token: $TMPSHARE_TOKEN")
  while [ $# -gt 0 ]; do
    case "$1" in
      -e|--expires) exp="${2:?missing value for $1}"; shift 2 ;;
      -v|--visibility) vis="${2:?missing value for $1}"; shift 2 ;;
      --public|--users|--private) vis="${1#--}"; shift ;;
      -p|--password) pw="${2:?missing value for $1}"; shift 2 ;;
      -w|--rw) ch="rw"; shift ;;
      -u|--unpack) unpack=1; shift ;;
      -r|--raw) unpack=0; shift ;;
      -h|--help)
        printf 'usage: tmpshare [-e dur] [-v public|users|private] [-p pass] [-w] [-u|-r] <file> [dur]\n' >&2
        return 0 ;;
      --) shift; break ;;
      -*) printf 'tmpshare: unknown option: %s\n' "$1" >&2; return 2 ;;
      *)
        if [ -z "$file" ]; then file="$1"
        elif [ -z "$exp" ]; then exp="$1"
        else printf 'tmpshare: unexpected argument: %s\n' "$1" >&2; return 2
        fi
        shift ;;
    esac
  done
  [ -z "$file" ] && [ $# -gt 0 ] && { file="$1"; shift; }
  [ -z "$exp" ] && [ $# -gt 0 ] && exp="$1"
  if [ -z "$file" ]; then
    printf 'usage: tmpshare [-e dur] [-v public|users|private] [-p pass] [-w] [-u|-r] <file> [dur]\n' >&2
    return 2
  fi
  if [ ! -f "$file" ]; then
    printf 'tmpshare: file not found: %s\n' "$file" >&2
    return 1
  fi
  if [ -z "$exp" ]; then
    if [ -t 0 ]; then
      printf 'Retention — 1) 1h  2) 24h  3) 7d  4) 30d  or custom [7d]: ' >&2
      read -r exp || return 1
      case "$exp" in
        "") exp="7d" ;;
        1) exp="1h" ;;
        2) exp="24h" ;;
        3) exp="7d" ;;
        4) exp="30d" ;;
      esac
    else
      exp="7d"
    fi
  fi
  q="?expires=$exp"
  case "$file" in
    *.zip|*.ZIP) [ -n "$unpack" ] && q="${q}&unpack=$unpack" ;;
  esac
  [ -n "$vis" ] && q="${q}&visibility=$vis"
  [ -n "$ch" ] && q="${q}&channel=$ch"
  [ -n "$pw" ] && hdrs+=(-H "X-Share-Password: $pw")
  name=$(basename "$file"); name=${name// /_}
  curl --fail-with-body -sS -T "$file" "${hdrs[@]}" "$TMPSHARE_URL/u/${name}${q}"
}

tmpshare-rev() {
  local unpack="" key file name q=""
  case "${1:-}" in -u|--unpack) unpack=1; shift ;; -r|--raw) unpack=0; shift ;; esac
  key="${1:?usage: tmpshare-rev [-u|-r] <key> <file>}"
  file="${2:?usage: tmpshare-rev [-u|-r] <key> <file>}"
  if [ ! -f "$file" ]; then
    printf 'tmpshare-rev: file not found: %s\n' "$file" >&2
    return 1
  fi
  case "$file" in
    *.zip|*.ZIP) [ -n "$unpack" ] && q="?unpack=$unpack" ;;
  esac
  name=$(basename "$file"); name=${name// /_}
  curl --fail-with-body -sS -T "$file" -H "X-Auth-Token: $TMPSHARE_TOKEN" \
    "$TMPSHARE_URL/u/${key}/${name}${q}"
}

tmpshare-set() {
  local key="${1:?usage: tmpshare-set <key> [-e dur] [-v vis] [-p pass|--no-password] [-w|--ro]}"
  shift
  local exp="" vis="" pw="" has_pw=0 ch="" esc
  local -a fields=()
  while [ $# -gt 0 ]; do
    case "$1" in
      -e|--expires) exp="${2:?missing value for $1}"; shift 2 ;;
      -v|--visibility) vis="${2:?missing value for $1}"; shift 2 ;;
      --public|--users|--private) vis="${1#--}"; shift ;;
      -p|--password) pw="${2:?missing value for $1}"; has_pw=1; shift 2 ;;
      --no-password) pw=""; has_pw=1; shift ;;
      -w|--rw) ch="rw"; shift ;;
      --ro) ch="ro"; shift ;;
      *) printf 'tmpshare-set: unknown option: %s\n' "$1" >&2; return 2 ;;
    esac
  done
  [ -n "$exp" ] && fields+=("\"expires\":\"$exp\"")
  [ -n "$vis" ] && fields+=("\"visibility\":\"$vis\"")
  [ -n "$ch" ] && fields+=("\"channel\":\"$ch\"")
  if [ "$has_pw" -eq 1 ]; then
    esc=${pw//\\/\\\\}; esc=${esc//\"/\\\"}
    fields+=("\"password\":\"$esc\"")
  fi
  if [ "${#fields[@]}" -eq 0 ]; then
    printf 'usage: tmpshare-set <key> [-e dur] [-v vis] [-p pass|--no-password] [-w|--ro]\n' >&2
    return 2
  fi
  local IFS=,
  curl --fail-with-body -sS -X PATCH -H "X-Auth-Token: $TMPSHARE_TOKEN" \
    -H "Content-Type: application/json" -d "{${fields[*]}}" \
    "$TMPSHARE_URL/api/$key"
}

tmpshare-rm() {
  curl --fail-with-body -sS -X DELETE -H "X-Auth-Token: $TMPSHARE_TOKEN" \
    "$TMPSHARE_URL/api/${1:?usage: tmpshare-rm <key>}"
}
```

`tmpshare` prompts for a retention duration (`1h`, `24h`, `7d`, `30d`, or a custom value) when none is passed. A `.zip` built by `bm-md2html` is served as a static site. Another `.zip` stays a file to download. `-u` serves any `.zip` as a site, and `-r` keeps any `.zip` as a file:

```sh
tmpshare docs.zip
tmpshare -u -w --public site.zip 14d
tmpshare archive.zip 24h
tmpshare-rev <key> site.zip
tmpshare-set <key> -e 30d -p secret --public
tmpshare-rm <key>
```

## Upload options and unpacked zip sites

Query parameters on `PUT /u/<name>`, form fields on `POST /`, and `tus` upload metadata accept the same options:

| Parameter | Values | Default | Description |
|---|---|---|---|
| `expires` | `30m`, `24h`, `7d`… | `DEFAULT_EXPIRES` (`168h`) | expiration lease capped at `MAX_EXPIRES` (`30d`) |
| `visibility` | `public`, `users`, `private` | `users` with OIDC, else `public` | who can access the share before any password check |
| `password` | string (or `X-Share-Password` header) | — | requires password unlock in addition to `visibility` |
| `unpack` | `1` or `true`, `0` or `false` | `true` for a `bm-md2html` zip, else `false` | extracts a `.zip` archive and serves its pages inline under `/<key>/` |
| `channel` | `ro`, `rw` | `ro` | `rw` lets readers write companion files under `/ch/<key>/data/` |
| `replace` | existing `<key>` | — | updates `<key>` in place and increments `rev` |

Publish a `.zip` bundle (such as a `bm-md2html` document archive with attachments) as an inline website with reader feedback enabled:

```sh
curl -T review.zip -H "X-Auth-Token: $TMPSHARE_TOKEN" \
  "$TMPSHARE_URL/u/review.zip?unpack=1&channel=rw&expires=14d"
```

When every file in the archive sits under a single top-level directory, `tmpshare` strips that directory automatically. `GET /<key>?download=1` still downloads the original `.zip` file.

The site opens on `index.html` at its root, else on the first page of its root in alphabetical order. A `bm-md2html` zip names its first page in the zip comment, and the site opens on this page.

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
