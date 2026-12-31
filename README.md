# Kirby MCP

An OAuth 2.1 [Model Context Protocol](https://modelcontextprotocol.io) server plugin for Kirby 6. Exposes blueprint-validated Kirby content tools and resources over Streamable HTTP (`/mcp`) with a built-in SQLite-backed OAuth 2.1 authorization server (`league/oauth2-server` + `mcp/sdk`), so remote MCP clients can authenticate with existing Kirby Panel accounts without an external database or identity provider.

Requires PHP 8.3+ (`ext-openssl`, `ext-pdo_sqlite`) and Kirby 6. Currently targets single-language sites (or the default language on multi-language sites). MIT licensed; Kirby has its own license.

## Install

```sh
composer require beromir/kirby-mcp
```

Composer installs the plugin to `site/plugins/mcp`. Allow both Composer plugins in your root `composer.json`:

```json
{
	"config": {
		"allow-plugins": {
			"getkirby/composer-installer": true,
			"php-http/discovery": true
		}
	}
}
```

Add the plugin's default storage directory to `.gitignore`:

```gitignore
/site/.mcp/
```

Enable the plugin in `site/config/config.php` (it is disabled by default):

```php
return [
	'beromir.mcp.enabled' => filter_var(getenv('KIRBY_MCP_ENABLED'), FILTER_VALIDATE_BOOLEAN),
	'beromir.mcp.templates' => ['article', 'note'],
	'beromir.mcp.allowPublish' => true,
	'beromir.mcp.allowDelete' => false,
];
```

## Connecting an MCP client

Point any Streamable HTTP MCP client (Claude Code, Cursor, Claude.ai, MCP Inspector) at:

```text
https://example.com/mcp
```

Example with Claude Code:

```sh
claude mcp add --transport http my-site https://example.com/mcp
```

On first connection, the client discovers metadata from `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`, registers dynamically via `POST /oauth/register` (RFC 7591), and opens `/oauth/authorize` in your browser:

1. Sign in with a Kirby user that has Panel access (`access.panel: true`) — if you already have an active Panel session in that browser, sign-in is skipped.
2. Approve the requested scopes (`mcp:read`, `mcp:write`).
3. The client exchanges the authorization code with PKCE (`S256`) and RFC 8707 `resource` binding at `POST /oauth/token` for an RS256 access JWT and refresh token.

Every tool call executes inside `$kirby->impersonate($user->id())` using the authenticated Kirby user's real role and blueprint permissions (never superuser).

## Built-in tools & resources

| Scope       | Name                 | Description                                                                                             |
| ----------- | -------------------- | ------------------------------------------------------------------------------------------------------- |
| `mcp:read`  | `get_site`           | Site fields and listable top-level pages (including drafts).                                            |
| `mcp:read`  | `list_pages`         | List children/drafts under the site or a parent page, filtered by status and template.                  |
| `mcp:read`  | `get_page`           | Full fields and attached files metadata for an accessible page or draft.                                |
| `mcp:read`  | `search_pages`       | Keyword search across listable pages and drafts.                                                        |
| `mcp:read`  | `get_blueprint`      | Resolved blueprint fields, types, `saveable`/`required` flags, and evaluated `query:` options.          |
| `mcp:write` | `create_page`        | Create a new **draft** validated via `Kirby\Form\Form`.                                                 |
| `mcp:write` | `update_page`        | Partial field update validated via `Kirby\Form\Form` (title changes go through `$page->changeTitle()`). |
| `mcp:write` | `change_page_status` | Transition a page between `draft`, `unlisted`, and `listed`.                                            |
| `mcp:write` | `delete_page`        | Permanently delete a page (only registered when `beromir.mcp.allowDelete` is `true`).                   |

Read-only resources (`mcp:read`): `kirby://site`, `kirby://blueprints/{name}`, `kirby://pages/{id}` (URL-encode slashes for nested page IDs, e.g. `kirby://pages/notes%2Fmy-note`).

## Extending with custom tools

Register site-specific tools via `beromir.mcp.extend` in `site/config/config.php`. Call `$requireScope` (or configure `beromir.mcp.toolScopes`) for any mutating tool so read-only `mcp:read` tokens receive a `403 insufficient_scope` challenge:

```php
use Beromir\Mcp\Config;
use Beromir\Mcp\Kirby\Policy;
use Kirby\Cms\App;
use Mcp\Server\Builder;
use Mcp\Server\RequestContext;

return [
	'beromir.mcp.enabled' => true,
	'beromir.mcp.extend' => function (Builder $builder, App $kirby, Policy $policy, callable $requireScope): void {
		$builder->addTool(
			handler: function (string $version, RequestContext $context) use ($kirby, $policy): array {
				return $policy->asAuthenticatedUser($context, function () use ($kirby, $version): array {
					// Mutate Kirby content under the authenticated user's permissions.
					return ['recorded' => $version];
				});
			},
			name: 'add_release',
			description: 'Record a release entry.',
		);

		$requireScope('add_release', [Config::SCOPE_WRITE]);
	},
];
```

## Options

| Option                                       | Default     | Description                                                                                                      |
| -------------------------------------------- | ----------- | ---------------------------------------------------------------------------------------------------------------- |
| `beromir.mcp.enabled`                        | `false`     | Master switch for registering MCP and OAuth routes.                                                              |
| `beromir.mcp.path`                           | `'mcp'`     | Endpoint path for Streamable HTTP MCP requests.                                                                  |
| `beromir.mcp.url`                            | `null`      | Override public base URL (defaults to Kirby's configured URL).                                                   |
| `beromir.mcp.storage`                        | `site/.mcp` | Directory for `oauth.sqlite` and auto-generated RSA/encryption keys (kept outside `site/accounts`).              |
| `beromir.mcp.templates`                      | `null`      | Optional allowlist of writable page templates (`null` allows all).                                               |
| `beromir.mcp.toolScopes`                     | `[]`        | Map of `toolName => ['mcp:write']` scopes merged into `ScopePolicy`.                                             |
| `beromir.mcp.allowPublish`                   | `true`      | Whether `change_page_status` can transition pages to `unlisted` or `listed`.                                     |
| `beromir.mcp.allowDelete`                    | `false`     | Whether to expose `delete_page`.                                                                                 |
| `beromir.mcp.trustForwardedHeaders`          | `false`     | Set `true` behind a trusted reverse proxy that sets `X-Forwarded-Host` and `X-Forwarded-Proto`.                  |
| `beromir.mcp.allowedHosts`                   | `[]`        | Extra `Host` headers allowed by DNS rebinding protection beyond loopback and the site host.                      |
| `beromir.mcp.allowedOrigins`                 | `[]`        | Extra browser origins allowed for CORS.                                                                          |
| `beromir.mcp.serverName`                     | site title  | Server name announced in MCP `initialize` and OAuth metadata.                                                    |
| `beromir.mcp.serverVersion`                  | `'0.1.0'`   | Server version announced in MCP `initialize`.                                                                    |
| `beromir.mcp.extend`                         | `null`      | Callback `(Builder $builder, App $kirby, Policy $policy, callable $requireScope)` to add custom tools/resources. |
| `beromir.mcp.oauth.prefix`                   | `'oauth'`   | URL prefix for `/authorize`, `/token`, and `/register`.                                                          |
| `beromir.mcp.oauth.privateKey`               | `null`      | Custom RSA private key path (never overwritten if missing).                                                      |
| `beromir.mcp.oauth.publicKey`                | `null`      | Custom RSA public key path (derived from the private key if omitted).                                            |
| `beromir.mcp.oauth.encryptionKey`            | `null`      | Custom encryption key for League auth codes and refresh tokens.                                                  |
| `beromir.mcp.oauth.accessTokenTtl`           | `'PT1H'`    | Access token lifetime (`DateInterval` spec).                                                                     |
| `beromir.mcp.oauth.refreshTokenTtl`          | `'P30D'`    | Refresh token lifetime (`DateInterval` spec).                                                                    |
| `beromir.mcp.oauth.authCodeTtl`              | `'PT10M'`   | Authorization code lifetime (`DateInterval` spec).                                                               |
| `beromir.mcp.oauth.dynamicRegistration`      | `true`      | Enable RFC 7591 `POST /oauth/register`.                                                                          |
| `beromir.mcp.oauth.maxDynamicClients`        | `200`       | Maximum stored dynamic clients (oldest never-used client is evicted first at capacity).                          |
| `beromir.mcp.oauth.clientPruneDays`          | `30`        | Prune inactive previously-used clients older than this many days.                                                |
| `beromir.mcp.oauth.unauthenticatedClientTtl` | `3600`      | Prune never-used dynamic clients older than this many seconds.                                                   |

## Security & deployment notes

- **Protect `site/.mcp/` from direct web access.** With Kirby's `public/` folder setup, `site/.mcp/` is outside the document root. If your webroot is the project root instead (Plainkit/Starterkit), ensure your web server blocks `/site/` (Kirby's `.htaccess` does this on Apache; add an explicit deny rule on Nginx/Caddy) or point `beromir.mcp.storage` to a directory outside the webroot.
- **HTTPS is required outside loopback.** MCP OAuth 2.1 metadata rejects plain `http://` for non-loopback hosts. Behind TLS termination (Caddy, Nginx, Cloudflare), set Kirby's `url` (or `beromir.mcp.url`) and enable `beromir.mcp.trustForwardedHeaders` only when your proxy strips untrusted `X-Forwarded-*` headers.
- **Rate-limit `/oauth/register` at the proxy.** Unused dynamic clients are evicted automatically at capacity so registration spam cannot lock out new clients, but adding per-IP rate limiting on `/oauth/register` in Caddy/Nginx is recommended on public sites.
- **Kirby 2FA & password changes.** Accounts with Kirby 6 2FA should sign in via `/panel` first, then complete consent at `/oauth/authorize`. Changing a Kirby user's password immediately invalidates all previously issued access and refresh tokens for that user.

## Testing

```sh
composer test
```
