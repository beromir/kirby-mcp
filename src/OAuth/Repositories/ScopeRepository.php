<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth\Repositories;

use Beromir\Mcp\Config;
use Beromir\Mcp\OAuth\Entities\ScopeEntity;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;

final class ScopeRepository implements ScopeRepositoryInterface
{
	/**
	 * @param list<string> $allowedScopes
	 */
	public function __construct(private readonly array $allowedScopes = [Config::SCOPE_READ, Config::SCOPE_WRITE]) {}

	public function getScopeEntityByIdentifier(string $identifier): ?ScopeEntityInterface
	{
		if (!in_array($identifier, $this->allowedScopes, true)) {
			return null;
		}

		return new ScopeEntity($identifier);
	}

	public function finalizeScopes(
		array $scopes,
		string $grantType,
		ClientEntityInterface $clientEntity,
		?string $userIdentifier = null,
		?string $authCodeId = null,
	): array {
		$filtered = [];

		foreach ($scopes as $scope) {
			if (in_array($scope->getIdentifier(), $this->allowedScopes, true)) {
				$filtered[$scope->getIdentifier()] = $scope;
			}
		}

		if ($filtered === []) {
			return [new ScopeEntity(Config::SCOPE_READ)];
		}

		return array_values($filtered);
	}
}
