<?php

declare(strict_types=1);

namespace Beromir\Mcp;

use Kirby\Cms\App;

final class Config
{
	public const SCOPE_READ = 'mcp:read';
	public const SCOPE_WRITE = 'mcp:write';

	public function __construct(private readonly App $kirby) {}

	public function enabled(): bool
	{
		return (bool) $this->kirby->option('beromir.mcp.enabled', false);
	}

	public function path(): string
	{
		return $this->trimmedPathOption('beromir.mcp.path', 'mcp');
	}

	public function oauthPrefix(): string
	{
		return $this->trimmedPathOption('beromir.mcp.oauth.prefix', 'oauth');
	}

	public function trustForwardedHeaders(): bool
	{
		return (bool) $this->kirby->option('beromir.mcp.trustForwardedHeaders', false);
	}

	public function baseUrl(): string
	{
		$configured = $this->nonEmptyStringOption('beromir.mcp.url');
		if ($configured !== null) {
			return rtrim($configured, '/');
		}

		$url = rtrim($this->kirby->url(), '/');
		if ($url !== '' && preg_match('#^https?://#i', $url) === 1) {
			return $url;
		}

		$rawHost = $this->trustForwardedHeaders()
			? $_SERVER['HTTP_X_FORWARDED_HOST'] ?? ($_SERVER['HTTP_HOST'] ?? 'localhost')
			: $_SERVER['HTTP_HOST'] ?? 'localhost';
		$host = self::firstHeaderValue((string) $rawHost) ?: 'localhost';

		$rawProto = $this->trustForwardedHeaders() ? $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? null : null;
		$proto = is_string($rawProto) ? strtolower(self::firstHeaderValue($rawProto)) : '';
		if (!in_array($proto, ['http', 'https'], true)) {
			$proto = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off' ? 'https' : 'http';
		}

		return $proto . '://' . $host;
	}

	public function resourceUrl(): string
	{
		return $this->baseUrl() . '/' . $this->path();
	}

	public function issuerUrl(): string
	{
		return $this->baseUrl();
	}

	public function storageDir(): string
	{
		$configured = $this->nonEmptyStringOption('beromir.mcp.storage');
		if ($configured !== null) {
			return rtrim($configured, '/');
		}

		// Keep storage outside site/accounts/ because Kirby\Cms\Users scans every
		// subdirectory under accounts as a user folder.
		return rtrim($this->kirby->root('site'), '/') . '/.mcp';
	}

	public function databasePath(): string
	{
		return $this->storageDir() . '/oauth.sqlite';
	}

	public function configuredPrivateKeyPath(): ?string
	{
		return $this->nonEmptyStringOption('beromir.mcp.oauth.privateKey');
	}

	public function privateKeyPath(): string
	{
		return $this->configuredPrivateKeyPath() ?? $this->storageDir() . '/private.key';
	}

	public function configuredPublicKeyPath(): ?string
	{
		return $this->nonEmptyStringOption('beromir.mcp.oauth.publicKey');
	}

	public function publicKeyPath(): string
	{
		return $this->configuredPublicKeyPath() ?? $this->storageDir() . '/public.key';
	}

	public function encryptionKey(): ?string
	{
		return $this->nonEmptyStringOption('beromir.mcp.oauth.encryptionKey');
	}

	public function encryptionKeyPath(): string
	{
		return $this->storageDir() . '/encryption.key';
	}

	public function accessTokenTtl(): string
	{
		return (string) $this->kirby->option('beromir.mcp.oauth.accessTokenTtl', 'PT1H');
	}

	public function refreshTokenTtl(): string
	{
		return (string) $this->kirby->option('beromir.mcp.oauth.refreshTokenTtl', 'P30D');
	}

	public function authCodeTtl(): string
	{
		return (string) $this->kirby->option('beromir.mcp.oauth.authCodeTtl', 'PT10M');
	}

	public function allowDynamicRegistration(): bool
	{
		return (bool) $this->kirby->option('beromir.mcp.oauth.dynamicRegistration', true);
	}

	public function maxDynamicClients(): int
	{
		return max(1, (int) $this->kirby->option('beromir.mcp.oauth.maxDynamicClients', 200));
	}

	public function clientPruneDays(): int
	{
		return max(1, (int) $this->kirby->option('beromir.mcp.oauth.clientPruneDays', 30));
	}

	public function unauthenticatedClientTtlSeconds(): int
	{
		return max(60, (int) $this->kirby->option('beromir.mcp.oauth.unauthenticatedClientTtl', 3600));
	}

	/**
	 * @return list<string>
	 */
	public function scopes(): array
	{
		return [self::SCOPE_READ, self::SCOPE_WRITE];
	}

	/**
	 * @return list<string>|null
	 */
	public function writableTemplates(): ?array
	{
		return $this->stringListOption('beromir.mcp.templates', lowercase: true);
	}

	/**
	 * @return array<string, list<string>>
	 */
	public function toolScopes(): array
	{
		$configured = $this->kirby->option('beromir.mcp.toolScopes', []);
		if (!is_array($configured)) {
			return [];
		}

		$result = [];
		foreach ($configured as $tool => $scopes) {
			if (!is_string($tool) || trim($tool) === '' || !is_array($scopes)) {
				continue;
			}

			$cleanScopes = array_values(
				array_filter(array_map(static fn(mixed $s): string => trim((string) $s), $scopes)),
			);
			if ($cleanScopes !== []) {
				$result[trim($tool)] = $cleanScopes;
			}
		}

		return $result;
	}

	public function allowPublish(): bool
	{
		return (bool) $this->kirby->option('beromir.mcp.allowPublish', true);
	}

	public function allowDelete(): bool
	{
		return (bool) $this->kirby->option('beromir.mcp.allowDelete', false);
	}

	public function serverName(): string
	{
		return $this->nonEmptyStringOption('beromir.mcp.serverName') ??
			($this->kirby->site()->title()->value() ?: 'Kirby MCP');
	}

	public function serverVersion(): string
	{
		return (string) $this->kirby->option('beromir.mcp.serverVersion', '0.1.0');
	}

	/**
	 * @return list<string>
	 */
	public function allowedHosts(): array
	{
		$hosts = ['localhost', '127.0.0.1', '[::1]'];

		$siteHost = parse_url($this->baseUrl(), PHP_URL_HOST);
		if (is_string($siteHost) && $siteHost !== '') {
			$hosts[] = strtolower($siteHost);
		}

		foreach ($this->stringListOption('beromir.mcp.allowedHosts', lowercase: true) ?? [] as $host) {
			$hosts[] = $host;
		}

		return array_values(array_unique($hosts));
	}

	/**
	 * @return list<string>
	 */
	public function allowedOrigins(): array
	{
		return $this->stringListOption('beromir.mcp.allowedOrigins') ?? [];
	}

	public function extendCallback(): ?callable
	{
		$extend = $this->kirby->option('beromir.mcp.extend');

		return is_callable($extend) ? $extend : null;
	}

	private function nonEmptyStringOption(string $key): ?string
	{
		$value = $this->kirby->option($key);

		if (!is_string($value)) {
			return null;
		}

		$trimmed = trim($value);

		return $trimmed !== '' ? $trimmed : null;
	}

	private function trimmedPathOption(string $key, string $default): string
	{
		$path = trim((string) $this->kirby->option($key, $default), '/');

		return $path !== '' ? $path : $default;
	}

	/**
	 * @return list<string>|null
	 */
	private function stringListOption(string $key, bool $lowercase = false): ?array
	{
		$value = $this->kirby->option($key);
		if (!is_array($value)) {
			return null;
		}

		$items = [];
		foreach ($value as $item) {
			$trimmed = trim((string) $item);
			if ($trimmed === '') {
				continue;
			}

			$items[] = $lowercase ? strtolower($trimmed) : $trimmed;
		}

		return $items;
	}

	public static function firstHeaderValue(string $header): string
	{
		$first = explode(',', $header, 2)[0];

		return trim($first);
	}
}
