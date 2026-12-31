<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth\Repositories;

use Beromir\Mcp\Kirby\Policy;
use Beromir\Mcp\OAuth\Entities\RefreshTokenEntity;
use Beromir\Mcp\OAuth\SqliteStore;
use Kirby\Cms\App;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;

final class RefreshTokenRepository implements RefreshTokenRepositoryInterface
{
	public function __construct(private readonly SqliteStore $store, private readonly App $kirby) {}

	public function getNewRefreshToken(): ?RefreshTokenEntityInterface
	{
		return new RefreshTokenEntity();
	}

	public function persistNewRefreshToken(RefreshTokenEntityInterface $refreshTokenEntity): void
	{
		$stmt = $this->store->pdo()->prepare(
			'INSERT INTO oauth_refresh_tokens (id, access_token_id, expires_at, revoked)
			 VALUES (:id, :access_token_id, :expires_at, 0)',
		);
		$stmt->execute([
			'id' => $refreshTokenEntity->getIdentifier(),
			'access_token_id' => $refreshTokenEntity->getAccessToken()->getIdentifier(),
			'expires_at' => $refreshTokenEntity->getExpiryDateTime()->getTimestamp(),
		]);
	}

	public function revokeRefreshToken(string $tokenId): void
	{
		$this->store->revokeToken(SqliteStore::TABLE_REFRESH_TOKENS, $tokenId);
	}

	public function isRefreshTokenRevoked(string $tokenId): bool
	{
		$stmt = $this->store->pdo()->prepare(
			'SELECT r.revoked, r.expires_at, a.user_id, a.created_at
			 FROM oauth_refresh_tokens r
			 LEFT JOIN oauth_access_tokens a ON a.id = r.access_token_id
			 WHERE r.id = :id
			 LIMIT 1',
		);
		$stmt->execute(['id' => $tokenId]);
		$row = $stmt->fetch();

		if (!is_array($row) || (int) $row['revoked'] === 1 || (int) $row['expires_at'] < time()) {
			return true;
		}

		$userId = is_string($row['user_id'] ?? null) ? $row['user_id'] : '';
		$user = $userId !== '' ? $this->kirby->user($userId) : null;
		if ($user === null || !Policy::canAccessMcp($user)) {
			return true;
		}

		$passwordTimestamp = $user->passwordTimestamp();
		$issuedAt = (int) ($row['created_at'] ?? 0);
		if ($passwordTimestamp !== null && $issuedAt > 0 && $issuedAt < $passwordTimestamp) {
			return true;
		}

		return false;
	}
}
