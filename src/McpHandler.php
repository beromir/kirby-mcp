<?php

declare(strict_types=1);

namespace Beromir\Mcp;

use Beromir\Mcp\Kirby\ContentResources;
use Beromir\Mcp\Kirby\ContentTools;
use Beromir\Mcp\Kirby\Policy;
use Beromir\Mcp\OAuth\OAuthService;
use Kirby\Cms\App;
use Mcp\Schema\ToolAnnotations;
use Mcp\Server\Server;
use Mcp\Server\Transport\Http\Middleware\AuthorizationMiddleware;
use Mcp\Server\Transport\Http\Middleware\CorsMiddleware;
use Mcp\Server\Transport\Http\Middleware\DnsRebindingProtectionMiddleware;
use Mcp\Server\Transport\Http\OAuth\ScopePolicy;
use Mcp\Server\Transport\StreamableHttpTransport;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class McpHandler
{
	public function __construct(
		private readonly App $kirby,
		private readonly Config $config,
		private readonly OAuthService $oauth,
	) {}

	public function handle(ServerRequestInterface $request): ResponseInterface
	{
		$psr17 = new Psr17Factory();
		$policy = new Policy($this->kirby, $this->config);
		$tools = new ContentTools($this->kirby, $policy);
		$resources = new ContentResources($tools);

		$readOnly = new ToolAnnotations(
			readOnlyHint: true,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		);
		$idempotentWrite = new ToolAnnotations(
			readOnlyHint: false,
			destructiveHint: false,
			idempotentHint: true,
			openWorldHint: false,
		);

		$builder = Server::builder()
			->setServerInfo($this->config->serverName(), $this->config->serverVersion())
			->setInstructions(
				'Kirby CMS content server. Call get_blueprint before creating or updating a page so field names and allowed options match the site schema. create_page always creates a draft; call change_page_status explicitly to publish.',
			)
			->addTool(
				handler: [$tools, 'getSite'],
				name: 'get_site',
				title: 'Get Site',
				description: 'Read Kirby site fields and top-level pages (including drafts).',
				annotations: $readOnly,
			)
			->addTool(
				handler: [$tools, 'listPages'],
				name: 'list_pages',
				title: 'List Pages',
				description: 'List Kirby pages under the site root or a parent page, optionally filtered by status (all, listed, unlisted, draft) and template.',
				annotations: $readOnly,
			)
			->addTool(
				handler: [$tools, 'getPage'],
				name: 'get_page',
				title: 'Get Page',
				description: 'Read a Kirby page or draft by ID (e.g. "notes/my-note" or "about"), including all fields and attached files.',
				annotations: $readOnly,
			)
			->addTool(
				handler: [$tools, 'searchPages'],
				name: 'search_pages',
				title: 'Search Pages',
				description: 'Search across Kirby pages and drafts by keyword, optionally scoped to a parent page and status.',
				annotations: $readOnly,
			)
			->addTool(
				handler: [$tools, 'getBlueprint'],
				name: 'get_blueprint',
				title: 'Get Blueprint',
				description: 'Inspect a Kirby blueprint (e.g. "site", "default", "note") with field types, required flags, and evaluated query options.',
				annotations: $readOnly,
			)
			->addTool(
				handler: [$tools, 'createPage'],
				name: 'create_page',
				title: 'Create Page Draft',
				description: 'Create a new Kirby page as a draft under the site root or a parent page, validated against its blueprint.',
				annotations: new ToolAnnotations(
					readOnlyHint: false,
					destructiveHint: false,
					idempotentHint: false,
					openWorldHint: false,
				),
			)
			->addTool(
				handler: [$tools, 'updatePage'],
				name: 'update_page',
				title: 'Update Page',
				description: 'Partially update fields on an existing Kirby page or draft, validated against its blueprint.',
				annotations: $idempotentWrite,
			)
			->addTool(
				handler: [$tools, 'changePageStatus'],
				name: 'change_page_status',
				title: 'Change Page Status',
				description: 'Transition a Kirby page between "draft", "unlisted", and "listed" (with optional numeric sort position).',
				annotations: $idempotentWrite,
			)
			->addResource(
				handler: [$resources, 'site'],
				uri: 'kirby://site',
				name: 'kirby-site',
				description: 'Kirby site fields and top-level page list.',
				mimeType: 'application/json',
			)
			->addResourceTemplate(
				handler: [$resources, 'blueprint'],
				uriTemplate: 'kirby://blueprints/{name}',
				name: 'kirby-blueprint',
				description: 'Resolved Kirby blueprint schema (use "site" or a page template name such as "note").',
				mimeType: 'application/json',
			)
			->addResourceTemplate(
				handler: [$resources, 'page'],
				uriTemplate: 'kirby://pages/{id}',
				name: 'kirby-page',
				description: 'Kirby page content and files (URL-encode slashes for nested page IDs, e.g. notes%2Fmy-note).',
				mimeType: 'application/json',
			);

		if ($this->config->allowDelete()) {
			$builder->addTool(
				handler: [$tools, 'deletePage'],
				name: 'delete_page',
				title: 'Delete Page',
				description: 'Permanently delete a Kirby page or draft by ID.',
				annotations: new ToolAnnotations(
					readOnlyHint: false,
					destructiveHint: true,
					idempotentHint: false,
					openWorldHint: false,
				),
			);
		}

		$toolScopes = array_merge(
			[
				'create_page' => [Config::SCOPE_WRITE],
				'update_page' => [Config::SCOPE_WRITE],
				'change_page_status' => [Config::SCOPE_WRITE],
				'delete_page' => [Config::SCOPE_WRITE],
			],
			$this->config->toolScopes(),
		);

		$extend = $this->config->extendCallback();
		if ($extend !== null) {
			$requireScope = static function (string $toolName, array $scopes) use (&$toolScopes): void {
				$toolScopes[$toolName] = array_values(array_map('strval', $scopes));
			};
			$extend($builder, $this->kirby, $policy, $requireScope);
		}

		$scopePolicy = new ScopePolicy(
			default: [Config::SCOPE_READ],
			tools: $toolScopes,
			implies: [
				Config::SCOPE_WRITE => [Config::SCOPE_READ],
			],
		);

		$allowedOrigins = $this->config->allowedOrigins();
		$middleware = [
			new CorsMiddleware(allowedOrigins: $allowedOrigins),
			new DnsRebindingProtectionMiddleware(
				allowedHosts: $this->config->allowedHosts(),
				allowedOrigins: $allowedOrigins,
				responseFactory: $psr17,
				streamFactory: $psr17,
			),
			new AuthorizationMiddleware(
				validator: $this->oauth->tokenValidator(),
				resourceMetadata: $this->oauth->protectedResourceMetadata(),
				scopePolicy: $scopePolicy,
				responseFactory: $psr17,
				streamFactory: $psr17,
			),
		];

		$transport = new StreamableHttpTransport(
			request: $request,
			responseFactory: $psr17,
			streamFactory: $psr17,
			middleware: $middleware,
		);

		return $builder->build()->run($transport);
	}
}
