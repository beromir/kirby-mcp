<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth\Repositories;

use Beromir\Mcp\OAuth\Entities\AccessTokenEntity;
use Beromir\Mcp\OAuth\SqliteStore;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;

final class AccessTokenRepository implements AccessTokenRepositoryInterface
{
	public function __construct(
		private readonly SqliteStore $store,
		private readonly ClientRepository $clients,
		private readonly string $issuer,
		private readonly string $audience,
		private readonly string $keyId,
	) {}

	public function getNewToken(
		ClientEntityInterface $clientEntity,
		array $scopes,
		?string $userIdentifier = null,
	): AccessTokenEntityInterface {
		$token = new AccessTokenEntity($this->issuer, $this->audience, $this->keyId);
		$token->setClient($clientEntity);

		foreach ($scopes as $scope) {
			$token->addScope($scope);
		}

		if ($userIdentifier !== null) {
			$token->setUserIdentifier($userIdentifier);
		}

		return $token;
	}

	public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
	{
		$scopes = array_map(
			static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(),
			$accessTokenEntity->getScopes(),
		);
		$clientId = $accessTokenEntity->getClient()->getIdentifier();

		$this->store->insertScopedToken(
			SqliteStore::TABLE_ACCESS_TOKENS,
			$accessTokenEntity->getIdentifier(),
			$clientId,
			$accessTokenEntity->getUserIdentifier(),
			$scopes,
			$accessTokenEntity->getExpiryDateTime()->getTimestamp(),
		);

		// League skips ClientRepository::validateClient() for public PKCE clients, so record
		// client activity on token issuance to prevent pruning active public clients.
		$this->clients->touchLastUsed($clientId);
	}

	public function revokeAccessToken(string $tokenId): void
	{
		$this->store->revokeToken(SqliteStore::TABLE_ACCESS_TOKENS, $tokenId);
	}

	public function isAccessTokenRevoked(string $tokenId): bool
	{
		return $this->store->isTokenRevoked(SqliteStore::TABLE_ACCESS_TOKENS, $tokenId);
	}
}
