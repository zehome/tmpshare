# tmpshare

Partage temporaire de fichiers. Upload via `curl`, lien public en retour.

## Installation (une fois)

Ajoute dans ton `~/.bashrc` ou `~/.zshrc` :

```sh
export TMPSHARE_URL="https://tmpshare.example.com"
export TMPSHARE_TOKEN="…"

tmpshare() {
  curl -T "$1" -H "X-Auth-Token: $TMPSHARE_TOKEN" \
    "$TMPSHARE_URL/u/$(basename "$1")"
}
```

## Utilisation

```sh
tmpshare rapport.pdf
```

Renvoie un JSON contenant `url` (lien court) et `url_named` (lien avec
le nom du fichier).

## Durée d'expiration

Ajoute `?expires=30m` (`2h`, `24h`, `168h`…) à l'URL :

```sh
curl -T secret.txt -H "X-Auth-Token: $TMPSHARE_TOKEN" \
  "$TMPSHARE_URL/u/secret.txt?expires=30m"
```

## Visibility

Each shared file has one of three visibilities:

- `public`: anyone with the link can download the file.
- `users`: a logged-in user with the link can download the file.
  A visitor who is not logged in goes to the single sign-on page,
  then back to the file.
- `private`: only the owner of the file and the admins can download it.

The default is `users` when single sign-on is set up, and `public`
otherwise. `DEFAULT_VISIBILITY` changes it. With `curl`, add
`visibility` to the URL:

```sh
curl -T rapport.pdf -H "X-Auth-Token: $TMPSHARE_TOKEN" \
  "$TMPSHARE_URL/u/rapport.pdf?visibility=public"
```

The owner and the admins can change the visibility later in the web
page. Files shared before visibilities existed stay `public`.

## Single sign-on (OIDC)

tmpshare can delegate the login of the web page to an OpenID Connect
provider such as Keycloak. A claim of the ID token gives the role:

- A user shares files, and sees and deletes their own files.
- An admin also sees and deletes the files of all users.

A person who matches neither rule is refused. The `UPLOAD_TOKEN` stays
optional. It gives the admin role, for example to upload with `curl`.

```sh
OIDC_ISSUER_URL=https://sso.example.com/realms/example
OIDC_CLIENT_ID=tmpshare
OIDC_CLIENT_SECRET=…
OIDC_USER_CLAIM=groups               # default: groups
OIDC_USER_VALUES=tmpshare-users      # comma-separated
OIDC_ADMIN_CLAIM=groups              # default: groups
OIDC_ADMIN_VALUES=tmpshare-admins    # comma-separated
OIDC_SCOPES="openid profile email"   # default
OIDC_SESSION_TTL=12h                 # default
```

At least one of `OIDC_USER_VALUES` and `OIDC_ADMIN_VALUES` is required.
A claim accepts a dotted path for nested claims, for example
`realm_access.roles` or `resource_access.tmpshare.roles`.
Sessions are kept in memory: a restart of tmpshare logs everyone out.

Keycloak client setup:

- Client authentication on, standard flow on.
- Valid redirect URI: `$BASE_URL/oidc/callback`.
- Valid post logout redirect URI: `$BASE_URL/`.
- A mapper puts the claim in the ID token. For groups, add a "Group
  Membership" mapper with the token claim name `groups`. With "Full
  group path" on, the values look like `/tmpshare-users`.
