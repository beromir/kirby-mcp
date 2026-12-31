<?php

declare(strict_types=1);

namespace Beromir\Mcp\OAuth;

use InvalidArgumentException;
use PDO;
use RuntimeException;
use Throwable;

final class SqliteStore
{
	public const TABLE_AUTH_CODES = 'oauth_auth_codes';
	public const TABLE_ACCESS_TOKENS = 'oauth_access_tokens';
	public const TABLE_REFRESH_TOKENS = 'oauth_refresh_tokens';

	private const TOKEN_TABLES = [self::TABLE_AUTH_CODES, self::TABLE_ACCESS_TOKENS, self::TABLE_REFRESH_TOKENS];

	private PDO $pdo;

	public function __construct(string $databasePath)
	{
		$dir = dirname($databasePath);
		if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
			throw new RuntimeException(sprintf('Unable to create SQLite directory "%s".', $dir));
		}

		$this->pdo = new PDO('sqlite:' . $databasePath);
		$this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
		$this->pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
		$this->pdo->exec('PRAGMA journal_mode = WAL');
		$this->pdo->exec('PRAGMA foreign_keys = ON');
		$this->pdo->exec('PRAGMA busy_timeout = 5000');

		$this->migrate();
		@chmod($databasePath, 0600);
	}

	public function pdo(): PDO
	{
		return $this->pdo;
	}

	/**
	 * Serializes single-use OAuth token operations across concurrent SQLite writers.
	 *
	 * @template T
	 * @param callable(): T $callback
	 * @return T
	 */
	public function transaction(callable $callback): mixed
	{
		$this->pdo->exec('BEGIN IMMEDIATE');
		$committed = false;

		try {
			$result = $callback();
			$this->pdo->exec('COMMIT');
			$committed = true;

			return $result;
		} catch (Throwable $e) {
			// Track commit state directly: PDO::inTransaction() ignores raw EXEC BEGIN on PHP 8.3.
			if (!$committed) {
				try {
					$this->pdo->exec('ROLLBACK');
				} catch (Throwable) {
				}
			}

			throw $e;
		}
	}

	/**
	 * @param list<string> $scopes
	 */
	public function insertScopedToken(
		string $table,
		string $id,
		string $clientId,
		?string $userId,
		array $scopes,
		int $expiresAt,
	): void {
		if (!in_array($table, [self::TABLE_AUTH_CODES, self::TABLE_ACCESS_TOKENS], true)) {
			throw new InvalidArgumentException(sprintf('Unsupported scoped token table "%s".', $table));
		}

		if ($table === self::TABLE_ACCESS_TOKENS) {
			$stmt = $this->pdo->prepare(
				'INSERT INTO oauth_access_tokens (id, client_id, user_id, scopes, created_at, expires_at, revoked)
				 VALUES (:id, :client_id, :user_id, :scopes, :created_at, :expires_at, 0)',
			);
			$stmt->execute([
				'id' => $id,
				'client_id' => $clientId,
				'user_id' => (string) ($userId ?? ''),
				'scopes' => json_encode(array_values($scopes), JSON_THROW_ON_ERROR),
				'created_at' => time(),
				'expires_at' => $expiresAt,
			]);

			return;
		}

		$stmt = $this->pdo->prepare(
			'INSERT INTO oauth_auth_codes (id, client_id, user_id, scopes, expires_at, revoked)
			 VALUES (:id, :client_id, :user_id, :scopes, :expires_at, 0)',
		);
		$stmt->execute([
			'id' => $id,
			'client_id' => $clientId,
			'user_id' => (string) ($userId ?? ''),
			'scopes' => json_encode(array_values($scopes), JSON_THROW_ON_ERROR),
			'expires_at' => $expiresAt,
		]);
	}

	public function revokeToken(string $table, string $id): void
	{
		$table = self::assertTokenTable($table);
		$this->pdo->prepare("UPDATE {$table} SET revoked = 1 WHERE id = :id")->execute(['id' => $id]);
	}

	public function isTokenRevoked(string $table, string $id): bool
	{
		$table = self::assertTokenTable($table);
		$stmt = $this->pdo->prepare("SELECT revoked, expires_at FROM {$table} WHERE id = :id LIMIT 1");
		$stmt->execute(['id' => $id]);
		$row = $stmt->fetch();

		if (!is_array($row)) {
			return true;
		}

		return (int) $row['revoked'] === 1 || (int) $row['expires_at'] < time();
	}

	public function pruneExpired(int $unusedClientDays, int $unauthenticatedClientSeconds = 3600): void
	{
		$now = time();
		$usedCutoff = $now - $unusedClientDays * 86400;
		$unauthCutoff = $now - $unauthenticatedClientSeconds;

		$this->pdo->prepare('DELETE FROM oauth_auth_codes WHERE expires_at < :now')->execute(['now' => $now]);
		$this->pdo->prepare('DELETE FROM oauth_refresh_tokens WHERE expires_at < :now')->execute(['now' => $now]);
		$this->pdo
			->prepare(
				'DELETE FROM oauth_access_tokens
				 WHERE expires_at < :now
				   AND id NOT IN (SELECT access_token_id FROM oauth_refresh_tokens WHERE revoked = 0 AND expires_at >= :now)',
			)
			->execute(['now' => $now]);

		$this->pdo
			->prepare(
				'DELETE FROM oauth_clients
				 WHERE (
				     (last_used_at IS NULL AND created_at < :unauth_cutoff)
				     OR (last_used_at IS NOT NULL AND last_used_at < :used_cutoff)
				   )
				   AND id NOT IN (
				     SELECT DISTINCT client_id FROM oauth_access_tokens WHERE revoked = 0 AND expires_at >= :now
				   )
				   AND id NOT IN (
				     SELECT DISTINCT a.client_id
				     FROM oauth_refresh_tokens r
				     INNER JOIN oauth_access_tokens a ON a.id = r.access_token_id
				     WHERE r.revoked = 0 AND r.expires_at >= :now
				   )',
			)
			->execute([
				'now' => $now,
				'unauth_cutoff' => $unauthCutoff,
				'used_cutoff' => $usedCutoff,
			]);
	}

	private static function assertTokenTable(string $table): string
	{
		if (!in_array($table, self::TOKEN_TABLES, true)) {
			throw new InvalidArgumentException(sprintf('Unsupported token table "%s".', $table));
		}

		return $table;
	}

	private function migrate(): void
	{
		$this->pdo->exec(
			'CREATE TABLE IF NOT EXISTS oauth_clients (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				secret_hash TEXT NULL,
				redirect_uris TEXT NOT NULL,
				is_confidential INTEGER NOT NULL DEFAULT 0,
				created_at INTEGER NOT NULL,
				last_used_at INTEGER NULL
			)',
		);

		$this->pdo->exec(
			'CREATE TABLE IF NOT EXISTS oauth_auth_codes (
				id TEXT PRIMARY KEY,
				client_id TEXT NOT NULL,
				user_id TEXT NOT NULL,
				scopes TEXT NOT NULL,
				expires_at INTEGER NOT NULL,
				revoked INTEGER NOT NULL DEFAULT 0
			)',
		);

		$this->pdo->exec(
			'CREATE TABLE IF NOT EXISTS oauth_access_tokens (
				id TEXT PRIMARY KEY,
				client_id TEXT NOT NULL,
				user_id TEXT NOT NULL,
				scopes TEXT NOT NULL,
				created_at INTEGER NOT NULL DEFAULT 0,
				expires_at INTEGER NOT NULL,
				revoked INTEGER NOT NULL DEFAULT 0
			)',
		);

		$this->pdo->exec(
			'CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
				id TEXT PRIMARY KEY,
				access_token_id TEXT NOT NULL,
				expires_at INTEGER NOT NULL,
				revoked INTEGER NOT NULL DEFAULT 0
			)',
		);

		// Upgrade databases created before `created_at` existed on oauth_access_tokens.
		$columns = $this->pdo->query('PRAGMA table_info(oauth_access_tokens)')->fetchAll();
		$columnNames = array_column($columns, 'name');
		if (!in_array('created_at', $columnNames, true)) {
			$this->pdo->exec('ALTER TABLE oauth_access_tokens ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0');
		}
	}
}
