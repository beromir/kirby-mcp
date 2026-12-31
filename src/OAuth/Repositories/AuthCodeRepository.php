<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth\Repositories;

use Beromir\Mcp\OAuth\Entities\AuthCodeEntity;
use Beromir\Mcp\OAuth\SqliteStore;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;

final class AuthCodeRepository implements AuthCodeRepositoryInterface
{
	public function __construct(private readonly SqliteStore $store) {}

	public function getNewAuthCode(): AuthCodeEntityInterface
	{
		return new AuthCodeEntity();
	}

	public function persistNewAuthCode(AuthCodeEntityInterface $authCodeEntity): void
	{
		$scopes = array_map(
			static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(),
			$authCodeEntity->getScopes(),
		);

		$this->store->insertScopedToken(
			SqliteStore::TABLE_AUTH_CODES,
			$authCodeEntity->getIdentifier(),
			$authCodeEntity->getClient()->getIdentifier(),
			$authCodeEntity->getUserIdentifier(),
			$scopes,
			$authCodeEntity->getExpiryDateTime()->getTimestamp(),
		);
	}

	public function revokeAuthCode(string $codeId): void
	{
		$this->store->revokeToken(SqliteStore::TABLE_AUTH_CODES, $codeId);
	}

	public function isAuthCodeRevoked(string $codeId): bool
	{
		return $this->store->isTokenRevoked(SqliteStore::TABLE_AUTH_CODES, $codeId);
	}
}
