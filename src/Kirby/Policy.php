<?php

declare(strict_types=1);

namespace Beromir\Mcp\Kirby;

use Beromir\Mcp\Config;
use Kirby\Cms\App;
use Kirby\Cms\User;
use Mcp\Server\Exception\ToolCallException;
use Mcp\Server\RequestContext;

final class Policy
{
	public function __construct(private readonly App $kirby, private readonly Config $config) {}

	public static function canAccessMcp(User $user): bool
	{
		return (bool) $user->role()->permissions()->for('access', 'panel');
	}

	/**
	 * Runs a callback under the real Kirby user identified by the OAuth token `sub`
	 * so Kirby's native role and blueprint permissions apply.
	 *
	 * @template T
	 * @param callable(): T $callback
	 * @return T
	 */
	public function asAuthenticatedUser(RequestContext $context, callable $callback): mixed
	{
		$userId = $context->getAccessToken()?->getSubject();

		if ($userId === null || $userId === '') {
			throw new ToolCallException('Authenticated Kirby user context is required.');
		}

		$user = $this->kirby->user($userId);
		if ($user === null || !self::canAccessMcp($user)) {
			throw new ToolCallException('Authenticated Kirby user is not authorized for MCP access.');
		}

		return $this->kirby->impersonate($user->id(), $callback);
	}

	public function assertTemplateWritable(string $template): void
	{
		$allowed = $this->config->writableTemplates();
		if ($allowed === null) {
			return;
		}

		if (!in_array(strtolower($template), $allowed, true)) {
			throw new ToolCallException(sprintf('Template "%s" is not writable via MCP.', $template));
		}
	}

	public function assertTopLevelSlugAllowed(string $slug): void
	{
		$reserved = [
			strtolower(explode('/', $this->config->path(), 2)[0]),
			strtolower(explode('/', $this->config->oauthPrefix(), 2)[0]),
			'.well-known',
		];

		if (in_array(strtolower($slug), $reserved, true)) {
			throw new ToolCallException(sprintf('Top-level slug "%s" is reserved by MCP/OAuth routes.', $slug));
		}
	}

	public function assertCanPublish(): void
	{
		if (!$this->config->allowPublish()) {
			throw new ToolCallException('Changing page status beyond draft is disabled by server configuration.');
		}
	}

	public function assertCanDelete(): void
	{
		if (!$this->config->allowDelete()) {
			throw new ToolCallException('Deleting pages via MCP is disabled by server configuration.');
		}
	}
}
