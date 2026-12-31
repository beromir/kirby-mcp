<?php

declare(strict_types=1);

namespace Beromir\Mcp;

use InvalidArgumentException;
use Kirby\Http\Response as KirbyResponse;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7Server\ServerRequestCreator;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class HttpBridge
{
	public static function createServerRequest(?Config $config = null): ServerRequestInterface
	{
		$factory = new Psr17Factory();
		$creator = new ServerRequestCreator($factory, $factory, $factory, $factory);
		$request = $creator->fromGlobals();

		if ($config === null || !$config->trustForwardedHeaders()) {
			return $request;
		}

		$uri = $request->getUri();
		$rawProto = $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? null;
		if (is_string($rawProto)) {
			$proto = strtolower(Config::firstHeaderValue($rawProto));
			if (in_array($proto, ['http', 'https'], true)) {
				$uri = $uri->withScheme($proto);
			}
		}

		$rawHost = $_SERVER['HTTP_X_FORWARDED_HOST'] ?? null;
		if (is_string($rawHost)) {
			$parsed = self::parseHostHeader(Config::firstHeaderValue($rawHost));
			if ($parsed !== null) {
				try {
					$uri = $uri->withHost($parsed['host'])->withPort($parsed['port']);
					$request = $request->withHeader('Host', $parsed['header']);
				} catch (InvalidArgumentException) {
					// Ignore malformed forwarded host headers rather than crashing with 500.
				}
			}
		}

		return $request->withUri($uri, true);
	}

	/**
	 * @return array{host: string, port: ?int, header: string}|null
	 */
	public static function parseHostHeader(string $raw): ?array
	{
		if ($raw === '' || preg_match('/[\x00-\x20\x7F\/\\\\@]/', $raw) === 1) {
			return null;
		}

		if (str_starts_with($raw, '[')) {
			if (preg_match('/^(\[[0-9a-fA-F:]+\])(?::(\d+))?$/', $raw, $matches) !== 1) {
				return null;
			}

			$port = isset($matches[2]) ? (int) $matches[2] : null;
			if ($port !== null && ($port < 1 || $port > 65535)) {
				return null;
			}

			return [
				'host' => $matches[1],
				'port' => $port,
				'header' => $raw,
			];
		}

		$parts = explode(':', $raw, 2);
		$host = $parts[0];
		if ($host === '') {
			return null;
		}

		$port = null;
		if (isset($parts[1])) {
			if (!ctype_digit($parts[1])) {
				return null;
			}

			$port = (int) $parts[1];
			if ($port < 1 || $port > 65535) {
				return null;
			}
		}

		return [
			'host' => $host,
			'port' => $port,
			'header' => $raw,
		];
	}

	public static function toKirbyResponse(ResponseInterface $response): KirbyResponse
	{
		$headers = [];
		$contentType = null;
		$charset = null;

		foreach ($response->getHeaders() as $name => $values) {
			$value = implode(', ', $values);

			if (strtolower($name) === 'content-type') {
				if (preg_match('/^([^;]+)(?:;\s*charset=([^\s;]+))?/i', $value, $matches) === 1) {
					$contentType = trim($matches[1]);
					$charset = isset($matches[2]) ? trim($matches[2], "\"'") : null;
				} else {
					$contentType = $value;
				}
				continue;
			}

			$headers[$name] = $value;
		}

		$body = $response->getBody();
		if ($body->isSeekable()) {
			$body->rewind();
		}

		$bodyString = (string) $body;

		return new KirbyResponse(
			body: $bodyString,
			type: $contentType,
			code: $response->getStatusCode(),
			headers: $headers,
			charset: $charset,
		);
	}
}
