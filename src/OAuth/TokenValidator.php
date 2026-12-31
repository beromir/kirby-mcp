<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth;

use Beromir\Mcp\Config;
use Beromir\Mcp\Kirby\Policy;
use Beromir\Mcp\OAuth\Repositories\AccessTokenRepository;
use DateInterval;
use DateTimeImmutable;
use Kirby\Cms\App;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Exception as JwtException;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\UnencryptedToken;
use Lcobucci\JWT\Validation\Constraint\IssuedBy;
use Lcobucci\JWT\Validation\Constraint\PermittedFor;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Constraint\StrictValidAt;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
use Lcobucci\JWT\Validation\Validator;
use Mcp\Server\Authorization\AccessToken;
use Mcp\Server\Transport\Http\OAuth\AuthorizationResult;
use Mcp\Server\Transport\Http\OAuth\AuthorizationTokenValidatorInterface;
use Psr\Clock\ClockInterface;

final class TokenValidator implements AuthorizationTokenValidatorInterface
{
	public function __construct(
		private readonly App $kirby,
		private readonly Config $config,
		private readonly KeyManager $keys,
		private readonly AccessTokenRepository $accessTokens,
	) {}

	public function validate(string $accessToken): AuthorizationResult
	{
		try {
			$token = (new Parser(new JoseEncoder()))->parse($accessToken);
		} catch (JwtException) {
			return AuthorizationResult::unauthorized('invalid_token', 'The access token could not be parsed.');
		}

		if (!($token instanceof UnencryptedToken)) {
			return AuthorizationResult::unauthorized('invalid_token', 'Unsupported access token format.');
		}

		$clock = new class implements ClockInterface {
			public function now(): DateTimeImmutable
			{
				return new DateTimeImmutable();
			}
		};

		try {
			(new Validator())->assert(
				$token,
				new SignedWith(new Sha256(), InMemory::plainText($this->keys->publicKeyContents())),
				new StrictValidAt($clock, new DateInterval('PT30S')),
				new IssuedBy($this->config->issuerUrl()),
				new PermittedFor($this->config->resourceUrl()),
			);
		} catch (RequiredConstraintsViolated) {
			return AuthorizationResult::unauthorized('invalid_token', 'The access token is invalid or expired.');
		}

		$claims = $token->claims();
		$jti = $claims->get('jti');
		if (!is_string($jti) || $jti === '' || $this->accessTokens->isAccessTokenRevoked($jti)) {
			return AuthorizationResult::unauthorized('invalid_token', 'The access token has been revoked.');
		}

		$subject = $claims->get('sub');
		$user = is_string($subject) && $subject !== '' ? $this->kirby->user($subject) : null;
		if ($user === null || !Policy::canAccessMcp($user)) {
			return AuthorizationResult::unauthorized(
				'invalid_token',
				'The token subject is not authorized for MCP access.',
			);
		}

		$iat = $claims->get('iat');
		$passwordTimestamp = $user->passwordTimestamp();
		if (
			$passwordTimestamp !== null &&
			$iat instanceof DateTimeImmutable &&
			$iat->getTimestamp() < $passwordTimestamp
		) {
			return AuthorizationResult::unauthorized(
				'invalid_token',
				'The access token was invalidated by a password change.',
			);
		}

		$scopes = $this->extractScopes($claims->all());

		return AuthorizationResult::allow(new AccessToken($scopes, $claims->all()));
	}

	/**
	 * @param array<string, mixed> $claims
	 * @return list<string>
	 */
	private function extractScopes(array $claims): array
	{
		if (isset($claims['scopes']) && is_array($claims['scopes'])) {
			return array_values(
				array_filter(array_map('strval', $claims['scopes']), static fn(string $s): bool => $s !== ''),
			);
		}

		if (isset($claims['scope']) && is_string($claims['scope'])) {
			return array_values(array_filter(preg_split('/\s+/', trim($claims['scope'])) ?: []));
		}

		return [];
	}
}
