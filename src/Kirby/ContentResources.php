<?php

declare(strict_types=1);

namespace Beromir\Mcp\Kirby;

use Mcp\Server\Exception\ResourceNotFoundException;
use Mcp\Server\Exception\ResourceReadException;
use Mcp\Server\Exception\ToolCallException;
use Mcp\Server\RequestContext;

final class ContentResources
{
	public function __construct(private readonly ContentTools $tools) {}

	/**
	 * @return array<string, mixed>
	 */
	public function site(RequestContext $context): array
	{
		return $this->runRead(fn(): array => $this->tools->getSite($context));
	}

	/**
	 * @return array<string, mixed>
	 */
	public function blueprint(string $name, RequestContext $context): array
	{
		return $this->runRead(fn(): array => $this->tools->getBlueprint(rawurldecode($name), $context));
	}

	/**
	 * @return array<string, mixed>
	 */
	public function page(string $id, RequestContext $context): array
	{
		return $this->runRead(fn(): array => $this->tools->getPage(rawurldecode($id), $context));
	}

	/**
	 * @param callable(): array<string, mixed> $read
	 * @return array<string, mixed>
	 */
	private function runRead(callable $read): array
	{
		try {
			return $read();
		} catch (ToolCallException $e) {
			if (str_contains($e->getMessage(), 'was not found')) {
				throw new ResourceNotFoundException($e->getMessage(), 0, $e);
			}

			throw new ResourceReadException($e->getMessage(), 0, $e);
		}
	}
}
