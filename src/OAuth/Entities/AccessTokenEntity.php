<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth\Entities;

use DateTimeImmutable;
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use League\OAuth2\Server\CryptKeyInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;
use RuntimeException;
use SensitiveParameter;

final class AccessTokenEntity implements AccessTokenEntityInterface
{
	use EntityTrait;
	use TokenEntityTrait;

	private CryptKeyInterface $privateKey;

	public function __construct(
		private readonly string $issuer,
		private readonly string $audience,
		private readonly string $keyId,
	) {}

	public function setPrivateKey(#[SensitiveParameter] CryptKeyInterface $privateKey): void
	{
		$this->privateKey = $privateKey;
	}

	public function toString(): string
	{
		$privateKeyContents = $this->privateKey->getKeyContents();
		if ($privateKeyContents === '') {
			throw new RuntimeException('OAuth private key is empty.');
		}

		$config = Configuration::forAsymmetricSigner(
			new Sha256(),
			InMemory::plainText($privateKeyContents, $this->privateKey->getPassPhrase() ?? ''),
			InMemory::plainText('empty', 'empty'),
		);

		$scopes = array_values(
			array_map(static fn(ScopeEntityInterface $scope): string => $scope->getIdentifier(), $this->getScopes()),
		);
		$now = new DateTimeImmutable();

		// Bind `aud` to the canonical MCP resource URL (RFC 8707) and emit `client_id`
		// and `scope` (RFC 9068) so MCP clients and mcp/sdk read standard claims directly.
		return $config
			->builder()
			->withHeader('kid', $this->keyId)
			->issuedBy($this->issuer)
			->permittedFor($this->audience)
			->identifiedBy($this->getIdentifier())
			->issuedAt($now)
			->canOnlyBeUsedAfter($now)
			->expiresAt($this->getExpiryDateTime())
			->relatedTo($this->getUserIdentifier() ?? $this->getClient()->getIdentifier())
			->withClaim('client_id', $this->getClient()->getIdentifier())
			->withClaim('scope', implode(' ', $scopes))
			->withClaim('scopes', $scopes)
			->getToken($config->signer(), $config->signingKey())
			->toString();
	}
}
