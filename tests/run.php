<?php

declare(strict_types=1);

use Beromir\Mcp\Config;
use Beromir\Mcp\HttpBridge;
use Beromir\Mcp\McpHandler;
use Beromir\Mcp\OAuth\OAuthService;
use Kirby\Cms\App;
use Kirby\Cms\User;
use Kirby\Data\Data;
use Mcp\Server\Builder;
use Nyholm\Psr7\Factory\Psr17Factory;

$pluginRoot = dirname(__DIR__);
$projectRoot = dirname($pluginRoot, 3);

if (is_file($pluginRoot . '/kirby/bootstrap.php')) {
	require $pluginRoot . '/kirby/bootstrap.php';
} elseif (is_file($projectRoot . '/kirby/bootstrap.php')) {
	require $projectRoot . '/kirby/bootstrap.php';
} elseif (is_file($pluginRoot . '/vendor/autoload.php')) {
	require $pluginRoot . '/vendor/autoload.php';
}

require_once $pluginRoot . '/bootstrap.php';

$tmpRoot = sys_get_temp_dir() . '/kirby-mcp-test-' . bin2hex(random_bytes(4));
$tmpSite = $tmpRoot . '/site';
$tmpContent = $tmpRoot . '/content';
$tmpAccounts = $tmpSite . '/accounts';
$tmpSessions = $tmpSite . '/sessions';
$tmpBlueprints = $tmpSite . '/blueprints';

foreach ([$tmpContent, $tmpAccounts, $tmpSessions, $tmpBlueprints . '/pages', $tmpBlueprints . '/users'] as $dir) {
	mkdir($dir, 0777, true);
}

register_shutdown_function(static function () use ($tmpRoot, &$kirby): void {
	if (isset($kirby)) {
		try {
			$kirby->session()->destroy();
		} catch (Throwable) {
		}
	}

	if (!is_dir($tmpRoot)) {
		return;
	}

	$iterator = new RecursiveIteratorIterator(
		new RecursiveDirectoryIterator($tmpRoot, FilesystemIterator::SKIP_DOTS),
		RecursiveIteratorIterator::CHILD_FIRST,
	);

	foreach ($iterator as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}

	rmdir($tmpRoot);
});

// Minimal standalone blueprints so `composer test` runs identically after extraction.
file_put_contents(
	$tmpBlueprints . '/site.yml',
	<<<'YAML'
	title: Site
	fields:
	  notes:
	    type: pagelist
	    label: Notes
	  platforms:
	    type: tags
	    label: Platforms
	YAML
	,
);

file_put_contents(
	$tmpBlueprints . '/pages/note.yml',
	<<<'YAML'
	title: Note
	fields:
	  date:
	    type: date
	    label: Date
	    required: true
	  summary:
	    type: text
	    label: Summary
	    required: true
	  text:
	    type: textarea
	    label: Body
	YAML
	,
);

file_put_contents(
	$tmpBlueprints . '/pages/package.yml',
	<<<'YAML'
	title: Package
	fields:
	  platform:
	    type: select
	    label: Platform
	    required: true
	    options:
	      type: query
	      query: site.platforms.split
	  summary:
	    type: text
	    label: Summary
	    required: true
	YAML
	,
);

file_put_contents(
	$tmpBlueprints . '/pages/locked.yml',
	<<<'YAML'
	title: Locked
	options:
	  read: false
	  access: false
	  changeTitle: false
	fields:
	  secret:
	    type: text
	    label: Secret
	YAML
	,
);

file_put_contents(
	$tmpBlueprints . '/pages/notitle.yml',
	<<<'YAML'
	title: No Title Change
	options:
	  changeTitle: false
	fields:
	  summary:
	    type: text
	    label: Summary
	YAML
	,
);

file_put_contents(
	$tmpBlueprints . '/users/member.yml',
	<<<'YAML'
	title: Member
	permissions:
	  access:
	    panel: false
	YAML
	,
);

Data::write($tmpContent . '/site.txt', [
	'title' => 'MCP Test Site',
	'platforms' => 'Neos, Kirby, Other',
]);
Data::write($tmpContent . '/notes/default.txt', ['title' => 'Notes']);
Data::write($tmpContent . '/packages/default.txt', ['title' => 'Packages']);
Data::write($tmpContent . '/1_secret/locked.txt', ['title' => 'Secret', 'secret' => 'top-secret']);
Data::write($tmpContent . '/2_fixed/notitle.txt', ['title' => 'Fixed Title', 'summary' => 'Original']);
Data::write($tmpContent . '/notes/_drafts/incomplete/note.txt', ['title' => 'Incomplete Draft']);

$baseUrl = 'https://mcp-test.example';
$resourceUrl = $baseUrl . '/mcp';

$kirby = new App([
	'roots' => [
		'index' => $tmpRoot,
		'content' => $tmpContent,
		'site' => $tmpSite,
		'accounts' => $tmpAccounts,
		'sessions' => $tmpSessions,
		'blueprints' => $tmpBlueprints,
	],
	'options' => [
		'url' => $baseUrl,
		'beromir.mcp.enabled' => true,
		'beromir.mcp.url' => $baseUrl,
		'beromir.mcp.templates' => ['note', 'package', 'notitle'],
		'beromir.mcp.allowPublish' => true,
		'beromir.mcp.allowDelete' => false,
		'beromir.mcp.serverName' => 'MCP Test Site',
		'beromir.mcp.oauth.maxDynamicClients' => 2,
		'beromir.mcp.extend' => static function (Builder $builder, App $app, $policy, callable $requireScope): void {
			$builder->addTool(
				handler: static fn() => ['ok' => true],
				name: 'custom_write_tool',
				description: 'Custom write tool for scope test.',
			);
			$requireScope('custom_write_tool', [Config::SCOPE_WRITE]);
		},
	],
]);

[$adminUser, $memberUser] = $kirby->impersonate('kirby', static function () use ($kirby): array {
	$admin = $kirby->users()->create([
		'email' => 'admin@example.test',
		'role' => 'admin',
		'password' => 'test-password-12345',
		'name' => 'Admin',
	]);
	$member = $kirby->users()->create([
		'email' => 'member@example.test',
		'role' => 'member',
		'password' => 'member-password-12345',
		'name' => 'Member',
	]);

	return [$admin, $member];
});

function assertTrue(bool $condition, string $message): void
{
	if (!$condition) {
		fwrite(STDERR, "FAIL: {$message}\n");
		exit(1);
	}
}

$psr17 = new Psr17Factory();
$config = new Config($kirby);
$oauth = new OAuthService($kirby, $config);
$mcp = new McpHandler($kirby, $config, $oauth);
$rpcId = 0;

$decodeJson = static fn(string $raw): array => json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
$postJson = static fn(string $url, array $payload) => $psr17
	->createServerRequest('POST', $url)
	->withHeader('Content-Type', 'application/json')
	->withBody($psr17->createStream(json_encode($payload, JSON_THROW_ON_ERROR)));

$mcpCall = static function (array $payload, ?string $bearer = null) use ($mcp, $psr17, $resourceUrl): array {
	$req = $psr17
		->createServerRequest('POST', $resourceUrl)
		->withHeader('Host', 'mcp-test.example')
		->withHeader('Content-Type', 'application/json')
		->withHeader('Accept', 'application/json, text/event-stream')
		->withHeader('Mcp-Protocol-Version', '2025-11-25')
		->withBody($psr17->createStream(json_encode($payload, JSON_THROW_ON_ERROR)));

	if ($bearer !== null) {
		$req = $req->withHeader('Authorization', 'Bearer ' . $bearer);
	}

	$res = $mcp->handle($req);
	$raw = (string) $res->getBody();

	return [
		'status' => $res->getStatusCode(),
		'headers' => $res->getHeaders(),
		'body' => $raw !== '' ? json_decode($raw, true) : null,
	];
};

$callTool = static function (string $name, array $arguments, string $bearer) use ($mcpCall, &$rpcId): array {
	return $mcpCall(
		[
			'jsonrpc' => '2.0',
			'id' => ++$rpcId,
			'method' => 'tools/call',
			'params' => ['name' => $name, 'arguments' => $arguments === [] ? (object) [] : $arguments],
		],
		$bearer,
	);
};

// 1. Discovery endpoints are lazy (no SQLite/key creation yet) and support OPTIONS 204
$prmOptions = $oauth->handleProtectedResourceMetadata(
	$psr17->createServerRequest('OPTIONS', $baseUrl . '/.well-known/oauth-protected-resource'),
);
assertTrue($prmOptions->getStatusCode() === 204, 'Expected 204 on OPTIONS /.well-known/oauth-protected-resource');

$prmRes = $oauth->handleProtectedResourceMetadata(
	$psr17->createServerRequest('GET', $baseUrl . '/.well-known/oauth-protected-resource/mcp'),
);
$prm = $decodeJson((string) $prmRes->getBody());
assertTrue($prmRes->getStatusCode() === 200 && $prm['resource'] === $resourceUrl, 'Expected RFC 9728 metadata');
assertTrue(!is_file($config->databasePath()), 'Expected lazy OAuthService not to create SQLite on metadata GET');

$asmRes = $oauth->handleAuthorizationServerMetadata(
	$psr17->createServerRequest('GET', $baseUrl . '/.well-known/oauth-authorization-server'),
);
$asm = $decodeJson((string) $asmRes->getBody());
assertTrue($asm['code_challenge_methods_supported'] === ['S256'], 'Expected S256 PKCE advertised');

$jwksRes = $oauth->handleJwks($psr17->createServerRequest('GET', $baseUrl . '/.well-known/jwks.json'));
$jwks = $decodeJson((string) $jwksRes->getBody());
assertTrue(isset($jwks['keys'][0]['n'], $jwks['keys'][0]['e'], $jwks['keys'][0]['kid']), 'Expected RSA JWK');

// 2. Default storage (site/.mcp) must NOT corrupt Kirby\Cms\Users
assertTrue($config->storageDir() === $tmpSite . '/.mcp', 'Expected default storage outside site/accounts');
assertTrue($kirby->users()->count() === 2, 'Expected exactly 2 Kirby users');
assertTrue($kirby->users()->first() instanceof User, 'Expected users()->first() to be a User, not null');
$userIds = $kirby->users()->values(static fn(User $u): string => $u->id());
assertTrue(count($userIds) === 2, 'Expected users()->values() to succeed without null entries');

// 3. HttpBridge IPv6/multi-hop parsing and charset deduplication
assertTrue(
	HttpBridge::parseHostHeader('[::1]:8080') === ['host' => '[::1]', 'port' => 8080, 'header' => '[::1]:8080'],
	'Expected IPv6 host parsing',
);
assertTrue(HttpBridge::parseHostHeader('evil.example@good.example') === null, 'Expected host with userinfo rejected');
$kirbyHtml = HttpBridge::toKirbyResponse(
	$psr17
		->createResponse(200)
		->withHeader('Content-Type', 'text/html; charset=UTF-8')
		->withBody($psr17->createStream('<p>ok</p>')),
);
assertTrue(
	$kirbyHtml->type() === 'text/html' && $kirbyHtml->charset() === 'UTF-8',
	'Expected Content-Type charset split cleanly',
);
$kirby204 = HttpBridge::toKirbyResponse($psr17->createResponse(204));
assertTrue($kirby204->code() === 204 && $kirby204->body() === '', 'Expected empty body on 204');

// 4. DCR validation (redirect URIs, grant_types, unused-client eviction)
foreach (
	[
		'http://evil.example/cb',
		'http://127.evil.example/cb',
		'https://user@example.com/cb',
		'https://evil.com\\@good.com/cb',
		'javascript:alert(1)',
		'blob:https://example.com/abc',
	]
	as $badUri
) {
	$res = $oauth->handleRegister(
		$postJson($baseUrl . '/oauth/register', ['client_name' => 'Bad', 'redirect_uris' => [$badUri]]),
	);
	assertTrue($res->getStatusCode() === 400, "Expected invalid redirect URI rejected: {$badUri}");
}

$badGrant = $oauth->handleRegister(
	$postJson($baseUrl . '/oauth/register', [
		'redirect_uris' => ['https://client.example/cb'],
		'grant_types' => ['client_credentials'],
	]),
);
assertTrue($badGrant->getStatusCode() === 400, 'Expected unsupported grant_types rejected');

// Register 3 clients with maxDynamicClients=2 -> oldest unused client is evicted rather than 429 lockout
$c1 = $oauth->handleRegister(
	$postJson($baseUrl . '/oauth/register', ['client_name' => 'Unused 1', 'redirect_uris' => ['http://[::1]:8080/cb']]),
);
$c2 = $oauth->handleRegister(
	$postJson($baseUrl . '/oauth/register', ['client_name' => 'Unused 2', 'redirect_uris' => ['cursor://callback']]),
);
$redirectUri = 'http://127.0.0.1:43210/callback';
$dcrRes = $oauth->handleRegister(
	$postJson($baseUrl . '/oauth/register', ['client_name' => 'Claude Code', 'redirect_uris' => [$redirectUri]]),
);
assertTrue(
	$c1->getStatusCode() === 201 && $c2->getStatusCode() === 201 && $dcrRes->getStatusCode() === 201,
	'Expected unused client eviction at capacity',
);
$clientId = $decodeJson((string) $dcrRes->getBody())['client_id'];

// 5. /oauth/authorize security: PKCE required, array resource[] rejected, relative action URL, default scope, non-Panel blocked, deny flow
$missingPkce = $oauth->handleAuthorize(
	$psr17
		->createServerRequest('GET', $baseUrl . '/oauth/authorize')
		->withQueryParams(['response_type' => 'code', 'client_id' => $clientId, 'redirect_uri' => $redirectUri]),
);
assertTrue($missingPkce->getStatusCode() === 400, 'Expected missing PKCE rejected');

$arrayResource = $oauth->handleAuthorize(
	$psr17->createServerRequest('GET', $baseUrl . '/oauth/authorize')->withQueryParams(['resource' => [$resourceUrl]]),
);
assertTrue($arrayResource->getStatusCode() === 400, 'Expected array resource[] rejected');

$verifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
$spoofParams = [
	'response_type' => 'code',
	'client_id' => $clientId,
	'redirect_uri' => $redirectUri,
	'state' => 's1',
	'code_challenge' => $challenge,
	'code_challenge_method' => 'S256',
	'resource' => $resourceUrl,
];
$spoofReq = $psr17
	->createServerRequest('GET', 'https://evil.example/oauth/authorize?' . http_build_query($spoofParams))
	->withQueryParams($spoofParams);
$loginRes = $oauth->handleAuthorize($spoofReq);
$loginHtml = (string) $loginRes->getBody();
assertTrue(
	str_contains($loginHtml, 'action="/oauth/authorize?'),
	'Expected relative form action immune to Host spoofing',
);
assertTrue(
	str_contains($loginRes->getHeaderLine('Content-Security-Policy'), "form-action 'self'"),
	'Expected CSP header',
);
preg_match('/name="csrf" value="([^"]+)"/', $loginHtml, $m);
$initialCsrf = $m[1];

// Non-Panel user cannot sign in for MCP
$memberLogin = $oauth->handleAuthorize(
	$psr17
		->createServerRequest('POST', $baseUrl . '/oauth/authorize?' . http_build_query($spoofParams))
		->withQueryParams($spoofParams)
		->withParsedBody([
			'csrf' => $initialCsrf,
			'intent' => 'login',
			'email' => 'member@example.test',
			'password' => 'member-password-12345',
		]),
);
assertTrue(
	str_contains((string) $memberLogin->getBody(), 'Panel access') && $kirby->user() === null,
	'Expected non-Panel member blocked',
);

// Bad CSRF rejected
$badCsrf = $oauth->handleAuthorize(
	$psr17
		->createServerRequest('POST', $baseUrl . '/oauth/authorize?' . http_build_query($spoofParams))
		->withQueryParams($spoofParams)
		->withParsedBody([
			'csrf' => 'wrong',
			'intent' => 'login',
			'email' => 'admin@example.test',
			'password' => 'test-password-12345',
		]),
);
assertTrue(str_contains((string) $badCsrf->getBody(), 'Invalid session token'), 'Expected invalid CSRF rejected');

// Admin login rotates CSRF and omitted scope renders default mcp:read on consent screen
$consentRes = $oauth->handleAuthorize(
	$psr17
		->createServerRequest('POST', $baseUrl . '/oauth/authorize?' . http_build_query($spoofParams))
		->withQueryParams($spoofParams)
		->withParsedBody([
			'csrf' => $initialCsrf,
			'intent' => 'login',
			'email' => 'admin@example.test',
			'password' => 'test-password-12345',
		]),
);
$consentHtml = (string) $consentRes->getBody();
assertTrue(str_contains($consentHtml, '<code>mcp:read</code>'), 'Expected omitted scope to display default mcp:read');
preg_match('/name="csrf" value="([^"]+)"/', $consentHtml, $m);
$rotatedCsrf = $m[1];
assertTrue($rotatedCsrf !== $initialCsrf, 'Expected CSRF token rotated after login');

// Deny returns access_denied redirect
$denyRes = $oauth->handleAuthorize(
	$psr17
		->createServerRequest('POST', $baseUrl . '/oauth/authorize?' . http_build_query($spoofParams))
		->withQueryParams($spoofParams)
		->withParsedBody(['csrf' => $rotatedCsrf, 'intent' => 'deny']),
);
assertTrue(
	$denyRes->getStatusCode() === 302 && str_contains($denyRes->getHeaderLine('Location'), 'error=access_denied'),
	'Expected access_denied on deny',
);

// Helper to mint tokens via full PKCE flow
$issueTokens = static function (string $scopeString) use (
	$oauth,
	$psr17,
	$baseUrl,
	$resourceUrl,
	$clientId,
	$redirectUri,
	$decodeJson,
): array {
	$v = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
	$c = rtrim(strtr(base64_encode(hash('sha256', $v, true)), '+/', '-_'), '=');
	$params = [
		'response_type' => 'code',
		'client_id' => $clientId,
		'redirect_uri' => $redirectUri,
		'scope' => $scopeString,
		'state' => 'st',
		'code_challenge' => $c,
		'code_challenge_method' => 'S256',
		'resource' => $resourceUrl,
	];
	$url = $baseUrl . '/oauth/authorize?' . http_build_query($params);
	$html = (string) $oauth
		->handleAuthorize($psr17->createServerRequest('GET', $url)->withQueryParams($params))
		->getBody();
	preg_match('/name="csrf" value="([^"]+)"/', $html, $m);

	$redirect = $oauth->handleAuthorize(
		$psr17
			->createServerRequest('POST', $url)
			->withQueryParams($params)
			->withParsedBody(['csrf' => $m[1], 'intent' => 'approve']),
	);
	parse_str((string) parse_url($redirect->getHeaderLine('Location'), PHP_URL_QUERY), $cb);

	// Wrong verifier must fail
	$badVerifier = $oauth->handleToken(
		$psr17->createServerRequest('POST', $baseUrl . '/oauth/token')->withParsedBody([
			'grant_type' => 'authorization_code',
			'client_id' => $clientId,
			'redirect_uri' => $redirectUri,
			'code' => $cb['code'],
			'code_verifier' => 'wrong-verifier-00000000000000000000000000000000000',
			'resource' => $resourceUrl,
		]),
	);
	assertTrue($badVerifier->getStatusCode() === 400, 'Expected wrong PKCE code_verifier rejected');

	$tokenReq = $psr17->createServerRequest('POST', $baseUrl . '/oauth/token')->withParsedBody([
		'grant_type' => 'authorization_code',
		'client_id' => $clientId,
		'redirect_uri' => $redirectUri,
		'code' => $cb['code'],
		'code_verifier' => $v,
		'resource' => $resourceUrl,
	]);
	$tokenRes = $oauth->handleToken($tokenReq);
	assertTrue($tokenRes->getStatusCode() === 200, 'Expected token issuance to succeed');

	// Replaying the same auth code must fail
	$replayRes = $oauth->handleToken($tokenReq);
	assertTrue($replayRes->getStatusCode() === 400, 'Expected auth code replay rejected');

	return $decodeJson((string) $tokenRes->getBody());
};

// 6. Unauthenticated /mcp -> 401; read-only token enforces scope policy (including custom extend tool!)
$unauth = $mcpCall([
	'jsonrpc' => '2.0',
	'id' => ++$rpcId,
	'method' => 'initialize',
	'params' => [
		'protocolVersion' => '2025-11-25',
		'capabilities' => (object) [],
		'clientInfo' => ['name' => 't', 'version' => '1'],
	],
]);
assertTrue(
	$unauth['status'] === 401 &&
		str_contains($unauth['headers']['WWW-Authenticate'][0] ?? '', 'oauth-protected-resource/mcp'),
	'Expected 401 RFC 9728 challenge',
);

$readTokens = $issueTokens('mcp:read');
$readBearer = $readTokens['access_token'];

// Verify public client last_used_at was updated on token issuance
$pdo = new PDO('sqlite:' . $config->databasePath());
$lastUsed = $pdo->query("SELECT last_used_at FROM oauth_clients WHERE id = '{$clientId}'")->fetchColumn();
assertTrue(
	is_numeric($lastUsed) && (int) $lastUsed > 0,
	'Expected public client last_used_at updated on token issuance',
);

// get_blueprint("site") works with pagelist display field; nonexistent blueprint fails cleanly
$siteBpRes = $callTool('get_blueprint', ['name' => 'site'], $readBearer);
assertTrue(
	($siteBpRes['body']['result']['isError'] ?? false) === false,
	'Expected get_blueprint("site") to succeed on pagelist field',
);
$siteBp = $decodeJson($siteBpRes['body']['result']['content'][0]['text']);
$notesField =
	array_values(array_filter($siteBp['fields'], static fn(array $f): bool => $f['name'] === 'notes'))[0] ?? null;
assertTrue($notesField !== null && $notesField['saveable'] === false, 'Expected pagelist marked saveable=false');

$missingBp = $callTool('get_blueprint', ['name' => 'does-not-exist'], $readBearer);
assertTrue(($missingBp['body']['result']['isError'] ?? false) === true, 'Expected nonexistent blueprint to error');

$pkgBp = $decodeJson(
	$callTool('get_blueprint', ['name' => 'package'], $readBearer)['body']['result']['content'][0]['text'],
);
$platformField = array_values(
	array_filter($pkgBp['fields'], static fn(array $f): bool => $f['name'] === 'platform'),
)[0];
assertTrue(
	array_column($platformField['options'], 'value') === ['Neos', 'Kirby', 'Other'],
	'Expected evaluated site.platforms query options',
);

// Blueprint read/access restrictions enforced on get_page, list_pages, search_pages, and resources
$lockedGet = $callTool('get_page', ['id' => 'secret'], $readBearer);
assertTrue(($lockedGet['body']['result']['isError'] ?? false) === true, 'Expected read:false page denied in get_page');
$topList = $decodeJson($callTool('list_pages', [], $readBearer)['body']['result']['content'][0]['text']);
assertTrue(
	!in_array('secret', array_column($topList['pages'], 'id'), true),
	'Expected read:false page filtered from list_pages',
);
$lockedSearch = $decodeJson(
	$callTool('search_pages', ['query' => 'top-secret'], $readBearer)['body']['result']['content'][0]['text'],
);
assertTrue($lockedSearch['count'] === 0, 'Expected read:false page excluded from search_pages');

// Read-only token blocked from built-in write tool AND custom extend write tool
assertTrue(
	$callTool('create_page', ['slug' => 'x', 'template' => 'note'], $readBearer)['status'] === 403,
	'Expected 403 on create_page with mcp:read',
);
assertTrue(
	$callTool('custom_write_tool', [], $readBearer)['status'] === 403,
	'Expected 403 on custom_write_tool with mcp:read',
);

// 7. Write token: custom extend tool, reserved slug, bad types, changeTitle guard, incomplete draft, full CRUD
$writeTokens = $issueTokens('mcp:read mcp:write');
$writeBearer = $writeTokens['access_token'];

assertTrue(
	($callTool('custom_write_tool', [], $writeBearer)['body']['result']['isError'] ?? false) === false,
	'Expected custom_write_tool allowed with mcp:write',
);

// Reserved top-level slug rejected
$reservedSlug = $callTool(
	'create_page',
	['slug' => 'mcp', 'template' => 'note', 'content' => ['date' => '2026-12-31', 'summary' => 'x']],
	$writeBearer,
);
assertTrue(($reservedSlug['body']['result']['isError'] ?? false) === true, 'Expected reserved top-level slug rejected');

// Malformed JSON field types return clean tool errors (not fatal TypeError / 500)
$badTitle = $callTool(
	'create_page',
	[
		'parent' => 'notes',
		'slug' => 'bad-title',
		'template' => 'note',
		'content' => ['title' => ['array'], 'date' => '2026-12-31', 'summary' => 's'],
	],
	$writeBearer,
);
assertTrue(($badTitle['body']['result']['isError'] ?? false) === true, 'Expected array title rejected cleanly');
$badSummary = $callTool(
	'create_page',
	[
		'parent' => 'notes',
		'slug' => 'bad-summary',
		'template' => 'note',
		'content' => ['title' => 'Ok', 'date' => '2026-12-31', 'summary' => ['array']],
	],
	$writeBearer,
);
assertTrue(
	($badSummary['body']['result']['isError'] ?? false) === true,
	'Expected non-scalar text field rejected cleanly',
);

// Partial update on an incomplete Panel draft succeeds for the field being updated
$partialDraft = $callTool(
	'update_page',
	['id' => 'notes/incomplete', 'content' => ['text' => 'Work in progress']],
	$writeBearer,
);
assertTrue(
	($partialDraft['body']['result']['isError'] ?? false) === false,
	'Expected partial update on incomplete draft to succeed',
);

// Blueprint changeTitle: false enforced when updating title
$blockedTitle = $callTool('update_page', ['id' => 'fixed', 'content' => ['title' => 'Hacked Title']], $writeBearer);
assertTrue(($blockedTitle['body']['result']['isError'] ?? false) === true, 'Expected changeTitle: false enforced');

// Full draft -> update -> publish -> read resource lifecycle
$created = $callTool(
	'create_page',
	[
		'parent' => 'notes',
		'slug' => 'mcp-launch',
		'template' => 'note',
		'content' => [
			'title' => 'MCP Launch',
			'date' => '2026-12-31',
			'summary' => 'Initial summary',
			'text' => 'Body',
		],
	],
	$writeBearer,
);
assertTrue(($created['body']['result']['isError'] ?? false) === false, 'Expected create_page to succeed');
$createdPage = $decodeJson($created['body']['result']['content'][0]['text']);
assertTrue(
	$createdPage['status'] === 'draft' && $createdPage['id'] === 'notes/mcp-launch',
	'Expected created page to be draft',
);

$updated = $callTool(
	'update_page',
	['id' => 'notes/mcp-launch', 'content' => ['title' => 'MCP Launch v1', 'text' => 'Updated body']],
	$writeBearer,
);
$updatedPage = $decodeJson($updated['body']['result']['content'][0]['text']);
assertTrue(
	$updatedPage['title'] === 'MCP Launch v1' && $updatedPage['content']['summary'] === 'Initial summary',
	'Expected title change and preserved summary',
);

$published = $callTool(
	'change_page_status',
	['id' => 'notes/mcp-launch', 'status' => 'listed', 'position' => 20261231],
	$writeBearer,
);
assertTrue(
	$decodeJson($published['body']['result']['content'][0]['text'])['status'] === 'listed',
	'Expected listed status',
);

$resRead = $mcpCall(
	[
		'jsonrpc' => '2.0',
		'id' => ++$rpcId,
		'method' => 'resources/read',
		'params' => ['uri' => 'kirby://pages/notes%2Fmcp-launch'],
	],
	$writeBearer,
);
assertTrue(
	$decodeJson($resRead['body']['result']['contents'][0]['text'])['id'] === 'notes/mcp-launch',
	'Expected resource read',
);

// 8. Refresh rotation + password change invalidates existing access and refresh tokens
$refresh1 = $oauth->handleToken(
	$psr17->createServerRequest('POST', $baseUrl . '/oauth/token')->withParsedBody([
		'grant_type' => 'refresh_token',
		'client_id' => $clientId,
		'refresh_token' => $writeTokens['refresh_token'],
		'resource' => $resourceUrl,
	]),
);
assertTrue($refresh1->getStatusCode() === 200, 'Expected refresh token exchange to succeed');
$refreshed = $decodeJson((string) $refresh1->getBody());

// Reusing rotated refresh token fails
$refreshReplay = $oauth->handleToken(
	$psr17->createServerRequest('POST', $baseUrl . '/oauth/token')->withParsedBody([
		'grant_type' => 'refresh_token',
		'client_id' => $clientId,
		'refresh_token' => $writeTokens['refresh_token'],
		'resource' => $resourceUrl,
	]),
);
assertTrue(
	$refreshReplay->getStatusCode() === 401 || $refreshReplay->getStatusCode() === 400,
	'Expected replayed refresh token rejected',
);

// Simulate password change newer than token issuance -> both access and refresh tokens immediately invalidated
$passwordFile = $tmpAccounts . '/' . $adminUser->id() . '/.htpasswd';
touch($passwordFile, time() + 60);
clearstatcache(true, $passwordFile);

$afterPwChange = $callTool('get_site', [], $refreshed['access_token']);
assertTrue($afterPwChange['status'] === 401, 'Expected access token rejected after password change');

$refreshAfterPwChange = $oauth->handleToken(
	$psr17->createServerRequest('POST', $baseUrl . '/oauth/token')->withParsedBody([
		'grant_type' => 'refresh_token',
		'client_id' => $clientId,
		'refresh_token' => $refreshed['refresh_token'],
		'resource' => $resourceUrl,
	]),
);
assertTrue(
	$refreshAfterPwChange->getStatusCode() === 401 || $refreshAfterPwChange->getStatusCode() === 400,
	'Expected refresh token rejected after password change',
);

echo "OK: standalone OAuth 2.1 security, Kirby permissions, blueprint validation, and MCP tests passed.\n";
