<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth;

use Beromir\Mcp\Config;
use Beromir\Mcp\Kirby\Policy;
use Beromir\Mcp\OAuth\Entities\UserEntity;
use Beromir\Mcp\OAuth\Repositories\AccessTokenRepository;
use Beromir\Mcp\OAuth\Repositories\AuthCodeRepository;
use Beromir\Mcp\OAuth\Repositories\ClientRepository;
use Beromir\Mcp\OAuth\Repositories\RefreshTokenRepository;
use Beromir\Mcp\OAuth\Repositories\ScopeRepository;
use DateInterval;
use Kirby\Cms\App;
use Kirby\Exception\PermissionException;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use Mcp\Server\Transport\Http\OAuth\ProtectedResourceMetadata;
use Mcp\Server\Transport\Http\OAuth\ProtectedResourceMetadataHandler;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Throwable;

final class OAuthService
{
	private const MAX_BODY_BYTES = 16384;

	private const BLOCKED_REDIRECT_SCHEMES = [
		'javascript',
		'data',
		'vbscript',
		'file',
		'blob',
		'about',
		'filesystem',
		'mailto',
		'tel',
		'ftp',
		'ws',
		'wss',
	];

	private ?SqliteStore $store = null;
	private ?KeyManager $keys = null;
	private ?ClientRepository $clients = null;
	private ?AccessTokenRepository $accessTokens = null;
	private ?AuthCodeRepository $authCodes = null;
	private ?RefreshTokenRepository $refreshTokens = null;
	private ?ScopeRepository $scopes = null;
	private readonly Psr17Factory $psr17;
	private readonly AuthorizeView $view;

	public function __construct(private readonly App $kirby, private readonly Config $config)
	{
		$this->psr17 = new Psr17Factory();
		$this->view = new AuthorizeView();
	}

	public function tokenValidator(): TokenValidator
	{
		return new TokenValidator($this->kirby, $this->config, $this->keys(), $this->accessTokenRepository());
	}

	public function accessTokenRepository(): AccessTokenRepository
	{
		return $this->accessTokens ??= new AccessTokenRepository(
			$this->store(),
			$this->clients(),
			$this->config->issuerUrl(),
			$this->config->resourceUrl(),
			$this->keys()->keyId(),
		);
	}

	public function protectedResourceMetadata(): ProtectedResourceMetadata
	{
		return new ProtectedResourceMetadata(
			resource: $this->config->resourceUrl(),
			authorizationServers: [$this->config->issuerUrl()],
			scopesSupported: $this->config->scopes(),
			resourceName: $this->config->serverName(),
		);
	}

	public function handleProtectedResourceMetadata(ServerRequestInterface $request): ResponseInterface
	{
		if ($request->getMethod() === 'OPTIONS') {
			return $this->withCorsHeaders($this->psr17->createResponse(204), $request);
		}

		$handler = new ProtectedResourceMetadataHandler($this->protectedResourceMetadata(), $this->psr17, $this->psr17);

		return $this->withCorsHeaders($handler->handle($request)->withHeader('Cache-Control', 'no-store'), $request);
	}

	public function handleAuthorizationServerMetadata(ServerRequestInterface $request): ResponseInterface
	{
		if ($request->getMethod() === 'OPTIONS') {
			return $this->withCorsHeaders($this->psr17->createResponse(204), $request);
		}

		$base = $this->config->issuerUrl();
		$prefix = $this->config->oauthPrefix();

		$metadata = [
			'issuer' => $base,
			'authorization_endpoint' => $base . '/' . $prefix . '/authorize',
			'token_endpoint' => $base . '/' . $prefix . '/token',
			'jwks_uri' => $base . '/.well-known/jwks.json',
			'response_types_supported' => ['code'],
			'grant_types_supported' => ['authorization_code', 'refresh_token'],
			'code_challenge_methods_supported' => ['S256'],
			'token_endpoint_auth_methods_supported' => ['none', 'client_secret_post', 'client_secret_basic'],
			'scopes_supported' => $this->config->scopes(),
		];

		if ($this->config->allowDynamicRegistration()) {
			$metadata['registration_endpoint'] = $base . '/' . $prefix . '/register';
		}

		return $this->withCorsHeaders($this->json($metadata, 200), $request);
	}

	public function handleJwks(ServerRequestInterface $request): ResponseInterface
	{
		if ($request->getMethod() === 'OPTIONS') {
			return $this->withCorsHeaders($this->psr17->createResponse(204), $request);
		}

		return $this->withCorsHeaders($this->json($this->keys()->jwks(), 200), $request);
	}

	public function handleRegister(ServerRequestInterface $request): ResponseInterface
	{
		$response =
			$request->getMethod() === 'OPTIONS' ? $this->psr17->createResponse(204) : $this->processRegister($request);

		return $this->withCorsHeaders($response, $request);
	}

	public function handleAuthorize(ServerRequestInterface $request): ResponseInterface
	{
		$query = $request->getQueryParams();

		if (($resourceError = $this->validateResourceParam($query['resource'] ?? null)) !== null) {
			return $resourceError;
		}

		$codeChallenge = $query['code_challenge'] ?? null;
		$challengeMethod = $query['code_challenge_method'] ?? null;
		if (!is_string($codeChallenge) || $codeChallenge === '' || $challengeMethod !== 'S256') {
			return $this->oauthError(
				'invalid_request',
				'PKCE with code_challenge and code_challenge_method=S256 is required.',
			);
		}

		$server = $this->buildAuthorizationServer();

		try {
			$authRequest = $server->validateAuthorizationRequest($request);
		} catch (OAuthServerException $e) {
			return $e->generateHttpResponse($this->psr17->createResponse());
		}

		$error = null;
		$user = $this->kirby->user();

		if ($user !== null && !Policy::canAccessMcp($user)) {
			$user = null;
			$error = 'Your Kirby account does not have Panel access required for MCP.';
		}

		if ($request->getMethod() === 'POST') {
			$body = $request->getParsedBody();
			$body = is_array($body) ? $body : [];
			$intent = is_string($body['intent'] ?? null) ? $body['intent'] : null;
			$csrfToken = is_string($body['csrf'] ?? null) ? $body['csrf'] : null;

			if (!$this->verifyCsrf($csrfToken)) {
				$error = 'Invalid session token. Please try again.';
			} elseif ($user === null && $intent === 'login') {
				$email = trim((string) ($body['email'] ?? ''));
				$password = (string) ($body['password'] ?? '');

				try {
					$loggedIn = $this->kirby->auth()->login($email, $password);
					if (!Policy::canAccessMcp($loggedIn)) {
						$this->kirby->auth()->logout();
						$error = 'Your Kirby account does not have Panel access required for MCP.';
					} else {
						$user = $loggedIn;
						$this->rotateCsrf();
					}
				} catch (PermissionException $e) {
					$error =
						str_contains(strtolower($e->getMessage()), 'code') ||
						str_contains(strtolower($e->getMessage()), 'challenge') ||
						str_contains(strtolower($e->getMessage()), 'permitted')
							? 'Additional authentication (such as 2FA) is required. Sign in via /panel first, then retry.'
							: 'Invalid email or password.';
				} catch (Throwable) {
					$error = 'Invalid email or password.';
				}
			} elseif ($user !== null && ($intent === 'approve' || $intent === 'deny')) {
				$this->rotateCsrf();
				$authRequest->setUser(new UserEntity($user->id()));
				$authRequest->setAuthorizationApproved($intent === 'approve');

				try {
					return $server->completeAuthorizationRequest($authRequest, $this->psr17->createResponse());
				} catch (OAuthServerException $e) {
					return $e->generateHttpResponse($this->psr17->createResponse());
				}
			}
		}

		$scopes = array_map(static fn($scope): string => $scope->getIdentifier(), $authRequest->getScopes());
		$clientName = $authRequest->getClient()->getName();
		$rawQuery = $request->getUri()->getQuery();
		// Always render a relative form action so Host / X-Forwarded-Host can never redirect credentials off-site.
		$actionUrl = '/' . $this->config->oauthPrefix() . '/authorize' . ($rawQuery !== '' ? '?' . $rawQuery : '');
		$csrf = $this->issueCsrf();

		if ($user === null) {
			return $this->html(
				$this->view->renderLogin($this->config->serverName(), $clientName, $actionUrl, $csrf, $error),
				200,
			);
		}

		return $this->html(
			$this->view->renderConsent(
				$this->config->serverName(),
				$clientName,
				$user,
				$scopes,
				$actionUrl,
				$csrf,
				$error,
			),
			200,
		);
	}

	public function handleToken(ServerRequestInterface $request): ResponseInterface
	{
		$response =
			$request->getMethod() === 'OPTIONS' ? $this->psr17->createResponse(204) : $this->processToken($request);

		return $this->withCorsHeaders($response, $request);
	}

	private function processRegister(ServerRequestInterface $request): ResponseInterface
	{
		if (!$this->config->allowDynamicRegistration()) {
			return $this->oauthError('registration_not_supported', 'Dynamic client registration is disabled.', 404);
		}

		$rawBody = $this->readBoundedBody($request);
		if ($rawBody === null) {
			return $this->oauthError('invalid_client_metadata', 'Request body too large.', 413);
		}

		$data = json_decode($rawBody, true);
		if (!is_array($data)) {
			return $this->oauthError('invalid_client_metadata', 'Request body must be a JSON object.');
		}

		$redirectUris = $data['redirect_uris'] ?? null;
		if (!is_array($redirectUris) || $redirectUris === [] || count($redirectUris) > 10) {
			return $this->oauthError(
				'invalid_redirect_uri',
				'redirect_uris must be a non-empty list of up to 10 URIs.',
			);
		}

		$validatedUris = [];
		foreach ($redirectUris as $uri) {
			if (!is_string($uri) || !$this->isAllowedRedirectUri($uri)) {
				return $this->oauthError(
					'invalid_redirect_uri',
					'Redirect URIs must use https, loopback http, or a native app scheme without credentials.',
				);
			}

			$validatedUris[] = $uri;
		}

		if (isset($data['grant_types'])) {
			if (
				!is_array($data['grant_types']) ||
				$data['grant_types'] === [] ||
				array_diff($data['grant_types'], ['authorization_code', 'refresh_token']) !== []
			) {
				return $this->oauthError('invalid_client_metadata', 'Unsupported grant_types requested.');
			}
		}

		if (isset($data['response_types'])) {
			if (
				!is_array($data['response_types']) ||
				$data['response_types'] === [] ||
				array_diff($data['response_types'], ['code']) !== []
			) {
				return $this->oauthError('invalid_client_metadata', 'Unsupported response_types requested.');
			}
		}

		$authMethod = is_string($data['token_endpoint_auth_method'] ?? null)
			? $data['token_endpoint_auth_method']
			: 'none';
		if (!in_array($authMethod, ['none', 'client_secret_post', 'client_secret_basic'], true)) {
			return $this->oauthError('invalid_client_metadata', 'Unsupported token_endpoint_auth_method.');
		}

		$clientName = is_string($data['client_name'] ?? null) ? trim($data['client_name']) : '';
		$clientName = $clientName !== '' ? $clientName : 'MCP Client';
		$clientName = substr(preg_replace('/[\x00-\x1F\x7F]/', '', $clientName) ?? 'MCP Client', 0, 120);

		$this->store()->pruneExpired(
			$this->config->clientPruneDays(),
			$this->config->unauthenticatedClientTtlSeconds(),
		);
		if (
			$this->clients()->countClients() >= $this->config->maxDynamicClients() &&
			!$this->clients()->evictOldestUnusedClient()
		) {
			return $this->oauthError('too_many_clients', 'Dynamic client registration limit reached.', 429);
		}

		$created = $this->clients()->registerClient($clientName, $validatedUris, $authMethod !== 'none');

		$payload = [
			'client_id' => $created['client_id'],
			'client_id_issued_at' => $created['client_id_issued_at'],
			'client_name' => $clientName,
			'redirect_uris' => $validatedUris,
			'grant_types' => ['authorization_code', 'refresh_token'],
			'response_types' => ['code'],
			'token_endpoint_auth_method' => $authMethod,
		];

		if ($created['client_secret'] !== null) {
			$payload['client_secret'] = $created['client_secret'];
			$payload['client_secret_expires_at'] = 0;
		}

		return $this->json($payload, 201);
	}

	private function processToken(ServerRequestInterface $request): ResponseInterface
	{
		if ($this->readBoundedBody($request) === null) {
			return $this->oauthError('invalid_request', 'Request body too large.', 413);
		}

		$body = $request->getParsedBody();
		if (is_array($body) && ($resourceError = $this->validateResourceParam($body['resource'] ?? null)) !== null) {
			return $resourceError;
		}

		$server = $this->buildAuthorizationServer();

		try {
			return $this->store()->transaction(
				fn(): ResponseInterface => $server->respondToAccessTokenRequest(
					$request,
					$this->psr17->createResponse(),
				),
			);
		} catch (OAuthServerException $e) {
			return $e->generateHttpResponse($this->psr17->createResponse());
		}
	}

	private function buildAuthorizationServer(): AuthorizationServer
	{
		$server = new AuthorizationServer(
			$this->clients(),
			$this->accessTokenRepository(),
			$this->scopes(),
			$this->keys()->privateKey(),
			$this->keys()->encryptionKey(),
		);
		$server->setDefaultScope(Config::SCOPE_READ);

		$accessTtl = new DateInterval($this->config->accessTokenTtl());
		$refreshTtl = new DateInterval($this->config->refreshTokenTtl());

		$authCodeGrant = new AuthCodeGrant(
			$this->authCodes(),
			$this->refreshTokens(),
			new DateInterval($this->config->authCodeTtl()),
		);
		$authCodeGrant->setRefreshTokenTTL($refreshTtl);
		$server->enableGrantType($authCodeGrant, $accessTtl);

		$refreshGrant = new RefreshTokenGrant($this->refreshTokens());
		$refreshGrant->setRefreshTokenTTL($refreshTtl);
		$server->enableGrantType($refreshGrant, $accessTtl);

		return $server;
	}

	private function validateResourceParam(mixed $resource): ?ResponseInterface
	{
		if ($resource === null || $resource === '') {
			return null;
		}

		if (!is_string($resource) || rtrim($resource, '/') !== rtrim($this->config->resourceUrl(), '/')) {
			return $this->oauthError('invalid_target', 'Requested resource does not match this MCP server.');
		}

		return null;
	}

	private function isAllowedRedirectUri(string $uri): bool
	{
		if ($uri === '' || strlen($uri) > 2048 || preg_match('/[\x00-\x20\x7F\\\\]/', $uri) === 1) {
			return false;
		}

		$parts = parse_url($uri);
		if (
			!is_array($parts) ||
			!isset($parts['scheme']) ||
			isset($parts['fragment']) ||
			isset($parts['user']) ||
			isset($parts['pass'])
		) {
			return false;
		}

		$scheme = strtolower($parts['scheme']);
		if (in_array($scheme, self::BLOCKED_REDIRECT_SCHEMES, true)) {
			return false;
		}

		$rawHost = $parts['host'] ?? '';
		if ($rawHost !== '' && preg_match('/[%\x80-\xff]/', $rawHost) === 1) {
			return false;
		}

		if ($scheme === 'https') {
			return $rawHost !== '';
		}

		if ($scheme === 'http') {
			$host = strtolower(trim($rawHost, '[]'));
			if ($host === 'localhost' || $rawHost === '[::1]') {
				return true;
			}

			return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && str_starts_with($host, '127.');
		}

		// Native desktop MCP clients (e.g. cursor://, vscode://) use custom URI schemes per RFC 8252.
		$path = $parts['path'] ?? '';

		return preg_match('/^[a-z][a-z0-9+.-]*$/', $scheme) === 1 && ($rawHost !== '' || $path !== '');
	}

	private function readBoundedBody(ServerRequestInterface $request): ?string
	{
		$stream = $request->getBody();
		if ($stream->isSeekable()) {
			$stream->rewind();
		}

		$content = $stream->read(self::MAX_BODY_BYTES + 1);
		if ($stream->isSeekable()) {
			$stream->rewind();
		}

		return strlen($content) > self::MAX_BODY_BYTES ? null : $content;
	}

	private function issueCsrf(): string
	{
		$session = $this->kirby->session();
		$existing = $session->get('beromir.mcp.csrf');
		if (is_string($existing) && $existing !== '') {
			return $existing;
		}

		return $this->rotateCsrf();
	}

	private function rotateCsrf(): string
	{
		$token = bin2hex(random_bytes(32));
		$this->kirby->session()->set('beromir.mcp.csrf', $token);

		return $token;
	}

	private function verifyCsrf(?string $token): bool
	{
		$expected = $this->kirby->session()->get('beromir.mcp.csrf');

		return is_string($expected) && is_string($token) && $expected !== '' && hash_equals($expected, $token);
	}

	private function oauthError(string $error, string $description, int $status = 400): ResponseInterface
	{
		return $this->json(['error' => $error, 'error_description' => $description], $status);
	}

	/**
	 * @param array<string, mixed> $payload
	 */
	private function json(array $payload, int $status): ResponseInterface
	{
		return $this->psr17
			->createResponse($status)
			->withHeader('Content-Type', 'application/json')
			->withHeader('Cache-Control', 'no-store')
			->withBody($this->psr17->createStream(json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)));
	}

	private function html(string $html, int $status): ResponseInterface
	{
		return $this->psr17
			->createResponse($status)
			->withHeader('Content-Type', 'text/html; charset=UTF-8')
			->withHeader('Cache-Control', 'no-store')
			->withHeader('X-Frame-Options', 'DENY')
			->withHeader('X-Content-Type-Options', 'nosniff')
			->withHeader('Referrer-Policy', 'no-referrer')
			->withHeader(
				'Content-Security-Policy',
				"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'",
			)
			->withBody($this->psr17->createStream($html));
	}

	private function withCorsHeaders(ResponseInterface $response, ServerRequestInterface $request): ResponseInterface
	{
		$origin = $request->getHeaderLine('Origin');
		if ($origin === '') {
			return $response;
		}

		$allowed = $this->config->allowedOrigins();
		$isWildcard = in_array('*', $allowed, true);
		$normalizedAllowed = array_map(self::normalizeOrigin(...), $allowed);

		if ($isWildcard || in_array(self::normalizeOrigin($origin), $normalizedAllowed, true)) {
			$response = $response
				->withHeader('Access-Control-Allow-Origin', $isWildcard ? '*' : $origin)
				->withHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
				->withHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');

			if (!$isWildcard) {
				$response = $response->withHeader('Vary', 'Origin');
			}
		}

		return $response;
	}

	private static function normalizeOrigin(string $origin): string
	{
		$origin = rtrim(strtolower($origin), '/');

		return preg_replace(['#^(https://.+):443$#', '#^(http://.+):80$#'], '$1', $origin) ?? $origin;
	}

	private function store(): SqliteStore
	{
		return $this->store ??= new SqliteStore($this->config->databasePath());
	}

	private function keys(): KeyManager
	{
		return $this->keys ??= new KeyManager($this->config);
	}

	private function clients(): ClientRepository
	{
		return $this->clients ??= new ClientRepository($this->store());
	}

	private function authCodes(): AuthCodeRepository
	{
		return $this->authCodes ??= new AuthCodeRepository($this->store());
	}

	private function refreshTokens(): RefreshTokenRepository
	{
		return $this->refreshTokens ??= new RefreshTokenRepository($this->store(), $this->kirby);
	}

	private function scopes(): ScopeRepository
	{
		return $this->scopes ??= new ScopeRepository($this->config->scopes());
	}
}
