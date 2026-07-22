<?php

declare(strict_types=1);

namespace Meetdavehq\SignedUrl;

/**
 * Generate and verify HMAC-signed temporary URLs (Laravel-style).
 *
 * Real-life source: SO threads on expiring download / signed links
 * @see https://stackoverflow.com/questions/3109978/algorithm-to-generate-a-one-time-password-token
 * @see https://stackoverflow.com/questions/15129104/what-is-the-best-way-to-generate-a-temporary-url
 * @see https://stackoverflow.com/questions/1304504/how-to-create-a-temporary-url-for-a-file
 */
final class SignedUrl
{
    public const QUERY_EXPIRES = 'expires';
    public const QUERY_SIGNATURE = 'signature';

    /**
     * @param string $secret App secret used for HMAC (never ship to clients)
     * @param string $algo   hash_hmac algorithm (sha256 recommended)
     */
    public function __construct(
        private readonly string $secret,
        private readonly string $algo = 'sha256'
    ) {
        if ($this->secret === '') {
            throw new \InvalidArgumentException('secret must not be empty');
        }
        if (!in_array($this->algo, hash_hmac_algos(), true)) {
            throw new \InvalidArgumentException('unsupported HMAC algorithm: ' . $this->algo);
        }
    }

    /**
     * Append expires + signature query params to a URL.
     *
     * @param string               $url        Absolute or relative URL to protect
     * @param int                  $ttlSeconds Lifetime from now (default 1 hour)
     * @param array<string, scalar|null> $extra Extra query params included in the signature
     * @param int|null             $now        Override clock (tests)
     */
    public function sign(string $url, int $ttlSeconds = 3600, array $extra = [], ?int $now = null): string
    {
        if ($ttlSeconds < 1) {
            throw new \InvalidArgumentException('ttlSeconds must be >= 1');
        }
        $now ??= time();
        $expires = $now + $ttlSeconds;

        $parts = $this->parseUrl($url);
        $query = $parts['query'];

        foreach ($extra as $key => $value) {
            if ($key === self::QUERY_SIGNATURE || $key === self::QUERY_EXPIRES) {
                throw new \InvalidArgumentException("reserved query key: {$key}");
            }
            $query[(string) $key] = $value === null ? '' : (string) $value;
        }

        $query[self::QUERY_EXPIRES] = (string) $expires;
        unset($query[self::QUERY_SIGNATURE]);

        $signature = $this->computeSignature($parts['path'], $query);
        $query[self::QUERY_SIGNATURE] = $signature;

        return $this->buildUrl($parts, $query);
    }

    /**
     * True when signature matches and expires is still in the future.
     *
     * @param int|null $now Override clock (tests)
     */
    public function isValid(string $url, ?int $now = null): bool
    {
        $now ??= time();
        $parts = $this->parseUrl($url);
        $query = $parts['query'];

        if (!isset($query[self::QUERY_SIGNATURE], $query[self::QUERY_EXPIRES])) {
            return false;
        }

        $signature = (string) $query[self::QUERY_SIGNATURE];
        $expires = (int) $query[self::QUERY_EXPIRES];
        if ($expires < 1 || $expires < $now) {
            return false;
        }

        unset($query[self::QUERY_SIGNATURE]);
        $expected = $this->computeSignature($parts['path'], $query);

        return hash_equals($expected, $signature);
    }

    /**
     * Unix timestamp of expiry, or null if missing/invalid format.
     */
    public function expiresAt(string $url): ?int
    {
        $parts = $this->parseUrl($url);
        if (!isset($parts['query'][self::QUERY_EXPIRES])) {
            return null;
        }
        $expires = (int) $parts['query'][self::QUERY_EXPIRES];
        return $expires > 0 ? $expires : null;
    }

    /**
     * Whether the URL is past its expires timestamp (ignores signature).
     */
    public function isExpired(string $url, ?int $now = null): bool
    {
        $now ??= time();
        $expires = $this->expiresAt($url);
        if ($expires === null) {
            return true;
        }
        return $expires < $now;
    }

    /**
     * @return array{scheme: ?string, host: ?string, port: ?int, user: ?string, pass: ?string, path: string, query: array<string, string>, fragment: ?string}
     */
    private function parseUrl(string $url): array
    {
        $parsed = parse_url($url);
        if ($parsed === false) {
            throw new \InvalidArgumentException('invalid URL: ' . $url);
        }

        $query = [];
        if (isset($parsed['query']) && $parsed['query'] !== '') {
            parse_str($parsed['query'], $raw);
            foreach ($raw as $k => $v) {
                if (is_array($v)) {
                    throw new \InvalidArgumentException('array query values are not supported');
                }
                $query[(string) $k] = (string) $v;
            }
        }

        return [
            'scheme' => $parsed['scheme'] ?? null,
            'host' => $parsed['host'] ?? null,
            'port' => isset($parsed['port']) ? (int) $parsed['port'] : null,
            'user' => $parsed['user'] ?? null,
            'pass' => $parsed['pass'] ?? null,
            'path' => $parsed['path'] ?? '/',
            'query' => $query,
            'fragment' => $parsed['fragment'] ?? null,
        ];
    }

    /**
     * @param array<string, string> $query
     */
    private function computeSignature(string $path, array $query): string
    {
        ksort($query);
        $payload = $path . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        return hash_hmac($this->algo, $payload, $this->secret);
    }

    /**
     * @param array{scheme: ?string, host: ?string, port: ?int, user: ?string, pass: ?string, path: string, query: array<string, string>, fragment: ?string} $parts
     * @param array<string, string> $query
     */
    private function buildUrl(array $parts, array $query): string
    {
        $url = '';
        if ($parts['scheme'] !== null) {
            $url .= $parts['scheme'] . '://';
        }
        if ($parts['user'] !== null) {
            $url .= $parts['user'];
            if ($parts['pass'] !== null) {
                $url .= ':' . $parts['pass'];
            }
            $url .= '@';
        }
        if ($parts['host'] !== null) {
            $url .= $parts['host'];
        }
        if ($parts['port'] !== null) {
            $url .= ':' . $parts['port'];
        }
        $url .= $parts['path'];
        if ($query !== []) {
            $url .= '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        }
        if ($parts['fragment'] !== null) {
            $url .= '#' . $parts['fragment'];
        }
        return $url;
    }
}
