<?php

declare(strict_types=1);

namespace Beromir\Mcp\Kirby;

use Kirby\Cms\App;
use Kirby\Cms\Blueprint;
use Kirby\Cms\Page;
use Kirby\Cms\Pages;
use Kirby\Cms\Site;
use Kirby\Exception\NotFoundException;
use Kirby\Form\Form;
use Kirby\Toolkit\Str;
use Mcp\Server\Exception\ToolCallException;
use Mcp\Server\RequestContext;
use Throwable;

final class ContentTools
{
	private const READ_STATUSES = ['all', 'listed', 'unlisted', 'draft'];
	private const WRITE_STATUSES = ['draft', 'unlisted', 'listed'];

	public function __construct(private readonly App $kirby, private readonly Policy $policy) {}

	/**
	 * @return array<string, mixed>
	 */
	public function getSite(RequestContext $context): array
	{
		return $this->policy->asAuthenticatedUser($context, function (): array {
			$site = $this->kirby->site();

			return [
				'title' => $site->title()->value(),
				'url' => $site->url(),
				'content' => $site->content()->toArray(),
				'children' => $this->pageSummaries($site->childrenAndDrafts()),
			];
		});
	}

	/**
	 * @return array<string, mixed>
	 */
	public function listPages(
		RequestContext $context,
		?string $parent = null,
		string $status = 'all',
		?string $template = null,
	): array {
		return $this->policy->asAuthenticatedUser($context, function () use ($parent, $status, $template): array {
			$this->assertStatus($status, self::READ_STATUSES);

			$container = $this->resolveContainer($parent);
			$collection = match ($status) {
				'listed' => $container->children()->listed(),
				'unlisted' => $container->children()->unlisted(),
				'draft' => $container->drafts(),
				default => $container->childrenAndDrafts(),
			};

			if ($template !== null && trim($template) !== '') {
				$targetTemplate = strtolower(trim($template));
				$collection = $collection->filter(
					static fn(Page $page): bool => strtolower($page->intendedTemplate()->name()) === $targetTemplate,
				);
			}

			return [
				'parent' => $container instanceof Page ? $container->id() : null,
				'status' => $status,
				'pages' => $this->pageSummaries($collection),
			];
		});
	}

	/**
	 * @return array<string, mixed>
	 */
	public function getPage(string $id, RequestContext $context): array
	{
		return $this->policy->asAuthenticatedUser($context, fn(): array => $this->pageDetail($this->requirePage($id)));
	}

	/**
	 * @return array<string, mixed>
	 */
	public function searchPages(
		string $query,
		RequestContext $context,
		?string $parent = null,
		string $status = 'all',
		int $limit = 20,
	): array {
		return $this->policy->asAuthenticatedUser($context, function () use ($query, $parent, $status, $limit): array {
			$needle = mb_strtolower(trim($query));
			if ($needle === '') {
				throw new ToolCallException('query must not be empty.');
			}

			$this->assertStatus($status, self::READ_STATUSES);

			$limit = max(1, min(100, $limit));
			$root = $this->resolveContainer($parent);
			$matches = [];

			foreach ($root->index(true) as $page) {
				if (!$page->isListable()) {
					continue;
				}

				if ($status !== 'all' && $page->status() !== $status) {
					continue;
				}

				$haystack = mb_strtolower(
					$page->id() .
						' ' .
						$page->title()->value() .
						' ' .
						self::stringifyContent($page->content()->toArray()),
				);

				if (str_contains($haystack, $needle)) {
					$matches[] = $this->pageSummary($page);
					if (count($matches) >= $limit) {
						break;
					}
				}
			}

			return [
				'query' => $query,
				'count' => count($matches),
				'pages' => $matches,
			];
		});
	}

	/**
	 * @return array<string, mixed>
	 */
	public function getBlueprint(string $name, RequestContext $context, ?string $pageId = null): array
	{
		return $this->policy->asAuthenticatedUser($context, function () use ($name, $pageId): array {
			$normalized = trim($name, '/');

			if ($normalized === 'site') {
				$model = $this->kirby->site();
				$blueprintName = 'site';
			} elseif ($pageId !== null && trim($pageId) !== '') {
				$model = $this->requirePage($pageId);
				$blueprintName = 'pages/' . $model->intendedTemplate()->name();
			} else {
				$template = str_starts_with($normalized, 'pages/') ? substr($normalized, 6) : $normalized;
				$blueprintName = 'pages/' . $template;
				$this->assertBlueprintExists($blueprintName);

				$model = new Page([
					'slug' => 'blueprint-preview',
					'template' => $template,
				]);
			}

			$blueprint = $model->blueprint();
			$form = Form::for($model);
			$fields = [];

			foreach ($form->fields() as $fieldName => $field) {
				$entry = [
					'name' => $fieldName,
					'type' => $field->type(),
					'label' => $field->label(),
					'saveable' => $field->hasValue(),
					'required' => method_exists($field, 'isRequired') ? (bool) $field->isRequired() : false,
				];

				if (method_exists($field, 'help')) {
					$help = $field->help();
					if (is_string($help) && $help !== '') {
						$entry['help'] = $help;
					}
				}

				if (method_exists($field, 'options')) {
					$options = $field->options();
					if (is_array($options) && $options !== []) {
						$entry['options'] = array_values(
							array_map(
								static fn(mixed $option): mixed => is_array($option)
									? [
										'value' => $option['value'] ?? null,
										'text' => $option['text'] ?? ($option['value'] ?? null),
									]
									: $option,
								$options,
							),
						);
					}
				}

				$fields[] = $entry;
			}

			return [
				'name' => $blueprintName,
				'title' => $blueprint->title(),
				'fields' => $fields,
			];
		});
	}

	/**
	 * @param array<string, mixed> $content
	 * @return array<string, mixed>
	 */
	public function createPage(
		string $slug,
		string $template,
		RequestContext $context,
		array $content = [],
		?string $parent = null,
	): array {
		return $this->policy->asAuthenticatedUser($context, function () use (
			$slug,
			$template,
			$content,
			$parent,
		): array {
			$cleanSlug = Str::slug($slug);
			if ($cleanSlug === '') {
				throw new ToolCallException('slug must contain at least one alphanumeric character.');
			}

			$cleanTemplate = strtolower(trim($template));
			if ($cleanTemplate === '') {
				throw new ToolCallException('template must not be empty.');
			}

			$this->policy->assertTemplateWritable($cleanTemplate);
			$this->assertBlueprintExists('pages/' . $cleanTemplate);

			$parentModel = $this->resolveContainer($parent);
			if ($parentModel instanceof Site) {
				$this->policy->assertTopLevelSlugAllowed($cleanSlug);
			}

			if ($parentModel->findPageOrDraft($cleanSlug) !== null) {
				throw new ToolCallException(
					sprintf('A page or draft with slug "%s" already exists under "%s".', $cleanSlug, $parent ?? '/'),
				);
			}

			$stub = new Page([
				'slug' => $cleanSlug,
				'template' => $cleanTemplate,
				'parent' => $parentModel instanceof Page ? $parentModel : null,
			]);

			$validated = $this->validateWithBlueprint($stub, $content, partial: false);

			return $this->mutatePage(
				'Failed to create page',
				static fn(): Page => $parentModel->createChild([
					'slug' => $cleanSlug,
					'template' => $cleanTemplate,
					'content' => $validated,
				]),
			);
		});
	}

	/**
	 * @param array<string, mixed> $content
	 * @return array<string, mixed>
	 */
	public function updatePage(string $id, array $content, RequestContext $context): array
	{
		return $this->policy->asAuthenticatedUser($context, function () use ($id, $content): array {
			$page = $this->requireWritablePage($id);
			$validated = $this->validateWithBlueprint($page, $content, partial: true);

			$title = null;
			if (array_key_exists('title', $validated)) {
				$title = (string) $validated['title'];
				unset($validated['title']);
			}

			return $this->mutatePage('Failed to update page', static function () use ($page, $title, $validated): Page {
				$updated = $page;

				// Route title changes through changeTitle() so Kirby's changeTitle guard and title validation run.
				if ($title !== null) {
					$updated = $updated->changeTitle($title);
				}

				if ($validated !== []) {
					$updated = $updated->update($validated, null, false);
				}

				return $updated;
			});
		});
	}

	/**
	 * @return array<string, mixed>
	 */
	public function changePageStatus(string $id, string $status, RequestContext $context, ?int $position = null): array
	{
		return $this->policy->asAuthenticatedUser($context, function () use ($id, $status, $position): array {
			$this->assertStatus($status, self::WRITE_STATUSES);

			$page = $this->requireWritablePage($id);
			if ($status !== 'draft') {
				$this->policy->assertCanPublish();
			}

			return $this->mutatePage(
				'Failed to change page status',
				static fn(): Page => $page->changeStatus($status, $position),
			);
		});
	}

	/**
	 * @return array<string, mixed>
	 */
	public function deletePage(string $id, RequestContext $context): array
	{
		return $this->policy->asAuthenticatedUser($context, function () use ($id): array {
			$this->policy->assertCanDelete();

			$page = $this->requireWritablePage($id);
			$deletedId = $page->id();

			try {
				$page->delete(false);
			} catch (Throwable $e) {
				throw new ToolCallException('Failed to delete page: ' . $e->getMessage(), 0, $e);
			}

			$this->kirby->setSite(null);

			return [
				'deleted' => true,
				'id' => $deletedId,
			];
		});
	}

	/**
	 * @param callable(): Page $write
	 * @return array<string, mixed>
	 */
	private function mutatePage(string $errorPrefix, callable $write): array
	{
		try {
			$page = $write();
		} catch (Throwable $e) {
			throw new ToolCallException($errorPrefix . ': ' . $e->getMessage(), 0, $e);
		}

		$detail = $this->pageDetail($page);
		$this->kirby->setSite(null);

		return $detail;
	}

	/**
	 * @return array<string, mixed>
	 */
	private function pageDetail(Page $page): array
	{
		$files = [];
		foreach ($page->files() as $file) {
			$files[] = [
				'filename' => $file->filename(),
				'type' => $file->type(),
				'mime' => $file->mime(),
				'size' => $file->size(),
				'url' => $file->url(),
				'content' => $file->content()->toArray(),
			];
		}

		return array_merge($this->pageSummary($page), [
			'content' => $page->content()->toArray(),
			'files' => $files,
		]);
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	private function pageSummaries(Pages $pages): array
	{
		$result = [];
		foreach ($pages as $page) {
			if ($page->isListable()) {
				$result[] = $this->pageSummary($page);
			}
		}

		return $result;
	}

	/**
	 * @return array<string, mixed>
	 */
	private function pageSummary(Page $page): array
	{
		return [
			'id' => $page->id(),
			'slug' => $page->slug(),
			'title' => $page->title()->value(),
			'template' => $page->intendedTemplate()->name(),
			'status' => $page->status(),
			'num' => $page->num(),
			'url' => $page->url(),
		];
	}

	private function resolveContainer(?string $parent): Page|Site
	{
		return $parent !== null && trim($parent) !== '' ? $this->requirePage($parent) : $this->kirby->site();
	}

	private function requireWritablePage(string $id): Page
	{
		$page = $this->requirePage($id);
		$this->policy->assertTemplateWritable($page->intendedTemplate()->name());

		return $page;
	}

	private function requirePage(string $id): Page
	{
		$cleanId = trim($id, '/');
		if ($cleanId === '') {
			throw new ToolCallException(sprintf('Page "%s" was not found.', $id));
		}

		// Walk segment by segment so nested drafts (e.g. "notes/my-draft") resolve reliably.
		$current = $this->kirby->site();
		foreach (explode('/', $cleanId) as $segment) {
			$next = $current->findPageOrDraft($segment);
			if ($next === null) {
				throw new ToolCallException(sprintf('Page "%s" was not found.', $id));
			}

			$current = $next;
		}

		if (!$current->isAccessible()) {
			throw new ToolCallException(sprintf('Access denied to page "%s".', $id));
		}

		return $current;
	}

	/**
	 * @param list<string> $allowed
	 */
	private function assertStatus(string $status, array $allowed): void
	{
		if (!in_array($status, $allowed, true)) {
			throw new ToolCallException('status must be one of: ' . implode(', ', $allowed) . '.');
		}
	}

	private function assertBlueprintExists(string $blueprintName): void
	{
		try {
			Blueprint::find($blueprintName);
		} catch (NotFoundException $e) {
			throw new ToolCallException(sprintf('Blueprint "%s" was not found.', $blueprintName), 0, $e);
		}
	}

	/**
	 * Validates input against Kirby's blueprint Form so field constraints and dynamic query
	 * options (such as site.platforms) are enforced identically to the Panel.
	 *
	 * @param array<string, mixed> $input
	 * @return array<string, mixed>
	 */
	private function validateWithBlueprint(Page $page, array $input, bool $partial): array
	{
		$normalizedInput = [];
		foreach ($input as $key => $value) {
			$normalizedInput[strtolower((string) $key)] = $value;
		}

		if (array_key_exists('title', $normalizedInput)) {
			if (!is_string($normalizedInput['title']) || trim($normalizedInput['title']) === '') {
				throw new ToolCallException('title must be a non-empty string.');
			}
		}

		$form = Form::for($page);
		$definedFields = [];
		foreach ($form->fields() as $fieldName => $field) {
			if ($field->hasValue()) {
				$definedFields[] = strtolower((string) $fieldName);
			}
		}

		$unknown = array_values(
			array_filter(
				array_keys($normalizedInput),
				static fn(string $key): bool => $key !== 'title' && !in_array($key, $definedFields, true),
			),
		);

		if ($unknown !== []) {
			throw new ToolCallException(
				sprintf(
					'Unknown field(s) for template "%s": %s.',
					$page->intendedTemplate()->name(),
					implode(', ', $unknown),
				),
			);
		}

		$fieldInput = $normalizedInput;
		unset($fieldInput['title']);

		$payload = $partial ? array_merge($page->content()->toArray(), $fieldInput) : $fieldInput;

		try {
			$form->submit($payload, passthrough: false);
		} catch (Throwable $e) {
			throw new ToolCallException('Invalid field input: ' . $e->getMessage(), 0, $e);
		}

		if ($form->isInvalid()) {
			$errors = $form->errors();
			// Allow updating a subset of fields on an incomplete draft without failing on untouched fields.
			if ($partial && $page->isDraft()) {
				$errors = array_intersect_key($errors, $fieldInput);
			}

			if ($errors !== []) {
				$messages = [];
				foreach ($errors as $field => $error) {
					$fieldMessages = is_array($error['message'] ?? null)
						? implode('; ', $error['message'])
						: (string) ($error['message'] ?? 'Invalid value');
					$messages[] = sprintf('%s: %s', $field, $fieldMessages);
				}

				throw new ToolCallException('Blueprint validation failed: ' . implode(' | ', $messages));
			}
		}

		$stored = $form->toStoredValues();

		if (array_key_exists('title', $normalizedInput)) {
			$stored['title'] = trim($normalizedInput['title']);
		} elseif (!$partial && !array_key_exists('title', $stored)) {
			$stored['title'] = ucfirst(str_replace('-', ' ', $page->slug()));
		}

		return $partial ? array_intersect_key($stored, $normalizedInput) : $stored;
	}

	/**
	 * @param array<mixed> $values
	 */
	private static function stringifyContent(array $values): string
	{
		$parts = [];
		array_walk_recursive($values, static function (mixed $value) use (&$parts): void {
			if (is_scalar($value)) {
				$parts[] = (string) $value;
			}
		});

		return implode(' ', $parts);
	}
}
