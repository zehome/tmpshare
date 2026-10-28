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

## Single sign-on (OIDC)

tmpshare can delegate the login of the web page to an OpenID Connect
provider such as Keycloak. A user gets full access when one value of a
claim of the ID token is in an allowed list. This user needs no token.
The `UPLOAD_TOKEN` stays optional: set it to keep the `curl` access.

```sh
OIDC_ISSUER_URL=https://sso.example.com/realms/example
OIDC_CLIENT_ID=tmpshare
OIDC_CLIENT_SECRET=…
OIDC_ADMIN_CLAIM=groups              # default: groups
OIDC_ADMIN_VALUES=tmpshare-admins    # comma-separated, required
OIDC_SCOPES="openid profile email"   # default
OIDC_SESSION_TTL=12h                 # default
```

`OIDC_ADMIN_CLAIM` accepts a dotted path for nested claims, for
example `realm_access.roles` or `resource_access.tmpshare.roles`.
Sessions are kept in memory: a restart of tmpshare logs everyone out.

Keycloak client setup:

- Client authentication on, standard flow on.
- Valid redirect URI: `$BASE_URL/oidc/callback`.
- Valid post logout redirect URI: `$BASE_URL/`.
- A mapper puts the claim in the ID token. For groups, add a "Group
  Membership" mapper with the token claim name `groups`. With "Full
  group path" on, the values look like `/tmpshare-admins`.
