<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth;

use Beromir\Mcp\Config;
use League\OAuth2\Server\CryptKey;
use RuntimeException;

final class KeyManager
{
	public function __construct(private readonly Config $config) {}

	public function privateKey(): CryptKey
	{
		$this->ensureKeyPair();

		return new CryptKey($this->config->privateKeyPath(), null, $this->config->configuredPrivateKeyPath() !== null);
	}

	public function publicKeyContents(): string
	{
		$this->ensureKeyPair();
		$contents = file_get_contents($this->config->publicKeyPath());

		if ($contents === false || $contents === '') {
			throw new RuntimeException('Unable to read OAuth public key.');
		}

		return $contents;
	}

	public function encryptionKey(): string
	{
		$configured = $this->config->encryptionKey();
		if ($configured !== null) {
			return $configured;
		}

		$path = $this->config->encryptionKeyPath();
		if (is_file($path)) {
			$existing = trim((string) file_get_contents($path));
			if ($existing !== '') {
				return $existing;
			}
		}

		return $this->withLock(function () use ($path): string {
			if (is_file($path)) {
				$existing = trim((string) file_get_contents($path));
				if ($existing !== '') {
					return $existing;
				}
			}

			$key = base64_encode(random_bytes(32));
			$this->writePrivateFile($path, $key);

			return $key;
		});
	}

	public function keyId(): string
	{
		return substr(hash('sha256', $this->publicKeyContents()), 0, 16);
	}

	/**
	 * @return array{keys: list<array<string, string>>}
	 */
	public function jwks(): array
	{
		$resource = openssl_pkey_get_public($this->publicKeyContents());
		if ($resource === false) {
			throw new RuntimeException('Unable to parse OAuth public key.');
		}

		$details = openssl_pkey_get_details($resource);
		if (!is_array($details) || !isset($details['rsa']['n'], $details['rsa']['e'])) {
			throw new RuntimeException('OAuth public key must be an RSA key.');
		}

		return [
			'keys' => [
				[
					'kty' => 'RSA',
					'use' => 'sig',
					'alg' => 'RS256',
					'kid' => $this->keyId(),
					'n' => self::base64UrlEncode($details['rsa']['n']),
					'e' => self::base64UrlEncode($details['rsa']['e']),
				],
			],
		];
	}

	private function ensureKeyPair(): void
	{
		$privatePath = $this->config->privateKeyPath();
		$publicPath = $this->config->publicKeyPath();

		if (is_file($privatePath) && is_file($publicPath)) {
			return;
		}

		$this->withLock(function () use ($privatePath, $publicPath): void {
			if (is_file($privatePath) && is_file($publicPath)) {
				return;
			}

			// Never overwrite an explicitly configured private key path.
			if ($this->config->configuredPrivateKeyPath() !== null && !is_file($privatePath)) {
				throw new RuntimeException(sprintf('Configured OAuth private key "%s" does not exist.', $privatePath));
			}

			if (is_file($privatePath)) {
				$privatePem = file_get_contents($privatePath);
				$resource = is_string($privatePem) ? openssl_pkey_get_private($privatePem) : false;
				$details = $resource !== false ? openssl_pkey_get_details($resource) : false;
				if (!is_array($details) || !isset($details['key'])) {
					throw new RuntimeException('Unable to derive OAuth public key from existing private key.');
				}

				$this->ensureDirectory(dirname($publicPath));
				$this->writePrivateFile($publicPath, $details['key'], 0644);

				return;
			}

			$this->ensureDirectory(dirname($privatePath));
			$this->ensureDirectory(dirname($publicPath));

			$resource = openssl_pkey_new([
				'private_key_bits' => 2048,
				'private_key_type' => OPENSSL_KEYTYPE_RSA,
			]);

			if ($resource === false) {
				throw new RuntimeException('Failed to generate RSA keypair for OAuth.');
			}

			$privatePem = '';
			if (!openssl_pkey_export($resource, $privatePem)) {
				throw new RuntimeException('Failed to export RSA private key for OAuth.');
			}

			$details = openssl_pkey_get_details($resource);
			if (!is_array($details) || !isset($details['key'])) {
				throw new RuntimeException('Failed to extract RSA public key for OAuth.');
			}

			$this->writePrivateFile($privatePath, $privatePem);
			$this->writePrivateFile($publicPath, $details['key'], 0644);
		});
	}

	/**
	 * @template T
	 * @param callable(): T $callback
	 * @return T
	 */
	private function withLock(callable $callback): mixed
	{
		$dir = $this->config->storageDir();
		$this->ensureDirectory($dir);

		$lockPath = $dir . '/.key.lock';
		$handle = fopen($lockPath, 'c+');
		if ($handle === false) {
			throw new RuntimeException('Unable to open OAuth key lockfile.');
		}

		@chmod($lockPath, 0600);

		try {
			if (!flock($handle, LOCK_EX)) {
				throw new RuntimeException('Unable to lock OAuth key generation.');
			}

			return $callback();
		} finally {
			flock($handle, LOCK_UN);
			fclose($handle);
		}
	}

	private function ensureDirectory(string $dir): void
	{
		if (is_dir($dir)) {
			return;
		}

		if (!mkdir($dir, 0700, true) && !is_dir($dir)) {
			throw new RuntimeException(sprintf('Unable to create OAuth storage directory "%s".', $dir));
		}
	}

	private function writePrivateFile(string $path, string $contents, int $mode = 0600): void
	{
		$tmp = $path . '.tmp.' . bin2hex(random_bytes(4));

		// Restrict permissions before writing key material so there is no world-readable window.
		if (!touch($tmp)) {
			throw new RuntimeException(sprintf('Unable to create OAuth file "%s".', $path));
		}

		@chmod($tmp, $mode);

		if (file_put_contents($tmp, $contents, LOCK_EX) === false) {
			@unlink($tmp);
			throw new RuntimeException(sprintf('Unable to write OAuth file "%s".', $path));
		}

		if (!rename($tmp, $path)) {
			@unlink($tmp);
			throw new RuntimeException(sprintf('Unable to finalize OAuth file "%s".', $path));
		}
	}

	private static function base64UrlEncode(string $binary): string
	{
		return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
	}
}
