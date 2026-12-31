<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth\Repositories;

use Beromir\Mcp\OAuth\Entities\ClientEntity;
use Beromir\Mcp\OAuth\SqliteStore;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;

final class ClientRepository implements ClientRepositoryInterface
{
	public function __construct(private readonly SqliteStore $store) {}

	public function getClientEntity(string $clientIdentifier): ?ClientEntityInterface
	{
		$stmt = $this->store->pdo()->prepare('SELECT * FROM oauth_clients WHERE id = :id LIMIT 1');
		$stmt->execute(['id' => $clientIdentifier]);
		$row = $stmt->fetch();

		if (!is_array($row)) {
			return null;
		}

		$uris = json_decode((string) $row['redirect_uris'], true);
		if (!is_array($uris)) {
			$uris = [];
		}

		return new ClientEntity(
			identifier: (string) $row['id'],
			name: (string) $row['name'],
			redirectUris: array_values(array_map('strval', $uris)),
			isConfidential: (int) $row['is_confidential'] === 1,
		);
	}

	public function validateClient(string $clientIdentifier, ?string $clientSecret, ?string $grantType): bool
	{
		$stmt = $this->store
			->pdo()
			->prepare('SELECT secret_hash, is_confidential FROM oauth_clients WHERE id = :id LIMIT 1');
		$stmt->execute(['id' => $clientIdentifier]);
		$row = $stmt->fetch();

		if (!is_array($row)) {
			return false;
		}

		$isConfidential = (int) $row['is_confidential'] === 1;
		if ($isConfidential) {
			if (!is_string($clientSecret) || $clientSecret === '' || !is_string($row['secret_hash'])) {
				return false;
			}

			if (!password_verify($clientSecret, $row['secret_hash'])) {
				return false;
			}
		}

		$this->touchLastUsed($clientIdentifier);

		return true;
	}

	public function touchLastUsed(string $clientIdentifier): void
	{
		$this->store
			->pdo()
			->prepare('UPDATE oauth_clients SET last_used_at = :now WHERE id = :id')
			->execute(['now' => time(), 'id' => $clientIdentifier]);
	}

	public function countClients(): int
	{
		return (int) $this->store->pdo()->query('SELECT COUNT(*) FROM oauth_clients')->fetchColumn();
	}

	public function evictOldestUnusedClient(): bool
	{
		$stmt = $this->store
			->pdo()
			->query('SELECT id FROM oauth_clients WHERE last_used_at IS NULL ORDER BY created_at ASC LIMIT 1');
		$id = $stmt ? $stmt->fetchColumn() : false;
		if (!is_string($id) || $id === '') {
			return false;
		}

		$this->store
			->pdo()
			->prepare('DELETE FROM oauth_clients WHERE id = :id')
			->execute(['id' => $id]);

		return true;
	}

	/**
	 * @param list<string> $redirectUris
	 * @return array{client_id: string, client_secret: ?string, client_id_issued_at: int}
	 */
	public function registerClient(string $name, array $redirectUris, bool $isConfidential): array
	{
		$clientId = 'mcp_' . bin2hex(random_bytes(16));
		$clientSecret = $isConfidential ? bin2hex(random_bytes(32)) : null;
		$secretHash = $clientSecret !== null ? password_hash($clientSecret, PASSWORD_DEFAULT) : null;
		$now = time();

		$stmt = $this->store->pdo()->prepare(
			'INSERT INTO oauth_clients (id, name, secret_hash, redirect_uris, is_confidential, created_at, last_used_at)
			 VALUES (:id, :name, :secret_hash, :redirect_uris, :is_confidential, :created_at, NULL)',
		);
		$stmt->execute([
			'id' => $clientId,
			'name' => $name,
			'secret_hash' => $secretHash,
			'redirect_uris' => json_encode(array_values($redirectUris), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
			'is_confidential' => $isConfidential ? 1 : 0,
			'created_at' => $now,
		]);

		return [
			'client_id' => $clientId,
			'client_secret' => $clientSecret,
			'client_id_issued_at' => $now,
		];
	}
}
