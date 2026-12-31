<?php

declare(strict_types=1);

use Beromir\Mcp\Config;
use Beromir\Mcp\HttpBridge;
use Beromir\Mcp\McpHandler;
use Beromir\Mcp\OAuth\OAuthService;
use Kirby\Cms\App;
use Kirby\Http\Response as KirbyResponse;

if (!class_exists(Config::class)) {
	require_once __DIR__ . '/bootstrap.php';
}

App::plugin('beromir/mcp', [
	'options' => [
		'enabled' => false,
		'path' => 'mcp',
		'url' => null,
		'storage' => null,
		'serverName' => null,
		'serverVersion' => '0.1.0',
		'templates' => null,
		'toolScopes' => [],
		'allowPublish' => true,
		'allowDelete' => false,
		'trustForwardedHeaders' => false,
		'allowedHosts' => [],
		'allowedOrigins' => [],
		'extend' => null,
		'oauth' => [
			'prefix' => 'oauth',
			'privateKey' => null,
			'publicKey' => null,
			'encryptionKey' => null,
			'accessTokenTtl' => 'PT1H',
			'refreshTokenTtl' => 'P30D',
			'authCodeTtl' => 'PT10M',
			'dynamicRegistration' => true,
			'maxDynamicClients' => 200,
			'clientPruneDays' => 30,
			'unauthenticatedClientTtl' => 3600,
		],
	],
	'routes' => static function (App $kirby): array {
		$config = new Config($kirby);
		if (!$config->enabled()) {
			return [];
		}

		$mcpPath = $config->path();
		$oauthPrefix = $config->oauthPrefix();
		$oauthService = static fn(): OAuthService => new OAuthService($kirby, $config);

		$route = static fn(string $pattern, string $method, Closure $handler): array => [
			'pattern' => $pattern,
			'method' => $method,
			// Non-static closure required because Kirby\Http\Router::call() binds $this to Route.
			'action' => function () use ($config, $handler): KirbyResponse {
				try {
					return HttpBridge::toKirbyResponse($handler(HttpBridge::createServerRequest($config)));
				} catch (Throwable) {
					return new KirbyResponse(
						body: json_encode(
							['error' => 'server_error', 'error_description' => 'Internal server error.'],
							JSON_THROW_ON_ERROR,
						),
						type: 'application/json',
						code: 500,
						headers: ['Cache-Control' => 'no-store'],
					);
				}
			},
		];

		return [
			$route(
				'.well-known/oauth-protected-resource',
				'GET|OPTIONS',
				static fn($req) => $oauthService()->handleProtectedResourceMetadata($req),
			),
			$route(
				'.well-known/oauth-protected-resource/' . $mcpPath,
				'GET|OPTIONS',
				static fn($req) => $oauthService()->handleProtectedResourceMetadata($req),
			),
			$route(
				'.well-known/oauth-authorization-server',
				'GET|OPTIONS',
				static fn($req) => $oauthService()->handleAuthorizationServerMetadata($req),
			),
			$route('.well-known/jwks.json', 'GET|OPTIONS', static fn($req) => $oauthService()->handleJwks($req)),
			$route(
				$oauthPrefix . '/register',
				'POST|OPTIONS',
				static fn($req) => $oauthService()->handleRegister($req),
			),
			$route($oauthPrefix . '/authorize', 'GET|POST', static fn($req) => $oauthService()->handleAuthorize($req)),
			$route($oauthPrefix . '/token', 'POST|OPTIONS', static fn($req) => $oauthService()->handleToken($req)),
			$route(
				$mcpPath,
				'GET|POST|DELETE|OPTIONS',
				static fn($req) => (new McpHandler($kirby, $config, $oauthService()))->handle($req),
			),
		];
	},
]);
