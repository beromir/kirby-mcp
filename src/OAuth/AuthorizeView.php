<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth;

use Beromir\Mcp\Config;
use Kirby\Cms\User;

final class AuthorizeView
{
	private const SCOPE_DESCRIPTIONS = [
		Config::SCOPE_READ => 'Read site content, pages, drafts, and blueprints',
		Config::SCOPE_WRITE =>
			'Create drafts, update fields, and change page status within your Kirby role permissions',
	];

	public function renderLogin(
		string $serverName,
		string $clientName,
		string $actionUrl,
		string $csrf,
		?string $error,
	): string {
		$siteTitle = self::e($serverName);
		$client = self::e($clientName);
		$action = self::e($actionUrl);
		$csrfEsc = self::e($csrf);
		$errorHtml = self::errorBanner($error);

		return self::layout(
			"Sign in · {$siteTitle}",
			<<<HTML
			<h1>Sign in to {$siteTitle}</h1>
			<p class="lead"><strong>{$client}</strong> wants to connect to your Kirby MCP server.</p>
			{$errorHtml}
			<form method="post" action="{$action}">
				<input type="hidden" name="csrf" value="{$csrfEsc}">
				<input type="hidden" name="intent" value="login">
				<label>
					<span>Email</span>
					<input type="email" name="email" required autocomplete="username" autofocus>
				</label>
				<label>
					<span>Password</span>
					<input type="password" name="password" required autocomplete="current-password">
				</label>
				<div class="actions">
					<button type="submit" class="primary">Continue</button>
				</div>
			</form>
			HTML
			,
		);
	}

	/**
	 * @param list<string> $scopes
	 */
	public function renderConsent(
		string $serverName,
		string $clientName,
		User $user,
		array $scopes,
		string $actionUrl,
		string $csrf,
		?string $error,
	): string {
		$siteTitle = self::e($serverName);
		$client = self::e($clientName);
		$userLabel = self::e($user->email());
		$role = self::e($user->role()->name());
		$action = self::e($actionUrl);
		$csrfEsc = self::e($csrf);
		$errorHtml = self::errorBanner($error);

		$scopeItems = '';
		foreach ($scopes as $scope) {
			$desc = self::SCOPE_DESCRIPTIONS[$scope] ?? $scope;
			$scopeItems .= '<li><code>' . self::e($scope) . '</code> — ' . self::e($desc) . '</li>';
		}

		return self::layout(
			"Authorize {$client} · {$siteTitle}",
			<<<HTML
			<h1>Authorize {$client}</h1>
			<p class="lead">Signed in as <strong>{$userLabel}</strong> ({$role}). Allow this client to access <strong>{$siteTitle}</strong> via MCP?</p>
			{$errorHtml}
			<ul class="scopes">{$scopeItems}</ul>
			<form method="post" action="{$action}">
				<input type="hidden" name="csrf" value="{$csrfEsc}">
				<div class="actions">
					<button type="submit" name="intent" value="deny" class="secondary">Deny</button>
					<button type="submit" name="intent" value="approve" class="primary">Allow</button>
				</div>
			</form>
			HTML
			,
		);
	}

	private static function errorBanner(?string $error): string
	{
		return $error !== null ? '<p class="error">' . self::e($error) . '</p>' : '';
	}

	private static function layout(string $title, string $body): string
	{
		return <<<HTML
		<!doctype html>
		<html lang="en">
		<head>
			<meta charset="utf-8">
			<meta name="viewport" content="width=device-width, initial-scale=1">
			<title>{$title}</title>
			<style>
				:root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
				body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; background: Canvas; color: CanvasText; }
				main { width: 100%; max-width: 420px; border: 1px solid color-mix(in srgb, CanvasText 14%, transparent); border-radius: 12px; padding: 28px; }
				h1 { margin: 0 0 8px; font-size: 1.25rem; font-weight: 600; }
				.lead { margin: 0 0 20px; font-size: 0.95rem; line-height: 1.5; opacity: 0.8; }
				.error { margin: 0 0 16px; padding: 10px 12px; border-radius: 8px; background: color-mix(in srgb, #dc2626 14%, transparent); color: #dc2626; font-size: 0.9rem; }
				label { display: block; margin-bottom: 14px; font-size: 0.9rem; }
				label span { display: block; margin-bottom: 6px; font-weight: 500; }
				input { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid color-mix(in srgb, CanvasText 20%, transparent); background: transparent; color: inherit; font: inherit; }
				.scopes { margin: 0 0 22px; padding-left: 18px; font-size: 0.92rem; line-height: 1.6; }
				.scopes li { margin-bottom: 6px; }
				code { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.85em; }
				.actions { display: flex; gap: 10px; justify-content: flex-end; margin-top: 20px; }
				button { padding: 9px 16px; border-radius: 8px; font: inherit; font-weight: 500; cursor: pointer; border: 1px solid transparent; }
				button.primary { background: #2563eb; color: #fff; }
				button.secondary { background: transparent; color: inherit; border-color: color-mix(in srgb, CanvasText 22%, transparent); }
			</style>
		</head>
		<body><main>{$body}</main></body>
		</html>
		HTML;
	}

	private static function e(string $value): string
	{
		return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
	}
}
