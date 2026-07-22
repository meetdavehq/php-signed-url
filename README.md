# meetdavehq/php-signed-url

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/PHP-%3E%3D8.1-777BB4?logo=php&logoColor=white)](#)
[![Packagist](https://img.shields.io/badge/packagist-meetdavehq%2Fphp--signed--url-orange)](#-installation)
[![Build100](https://img.shields.io/badge/Build100-%2332-blue)](#)
[![Portfolio](https://img.shields.io/badge/portfolio-meetdave.space-purple)](https://meetdave.space)
[![GitHub](https://img.shields.io/badge/GitHub-meetdavehq-181717?logo=github)](https://github.com/meetdavehq)

> **PHP package:** HMAC-signed temporary URLs for expiring invoice downloads, magic login links, and secure share links — no database required for the signature.

---

## About

| | |
|---|---|
| **Problem** | SaaS needs short-lived download / reset / share links. Teams invent ad-hoc tokens, forget expiry, or sign only part of the URL so attackers can swap query params. |
| **Solution** | HMAC-sign the **path + sorted query** with an `expires` timestamp. `isValid()` fails on tamper or expiry. Framework-agnostic (Laravel-style temporary signed URLs without Laravel). |
| **Full write-up** | [ABOUT.md](ABOUT.md) |

**Sources:** [temporary file URL](https://stackoverflow.com/questions/1304504/how-to-create-a-temporary-url-for-a-file) · [temporary URL patterns](https://stackoverflow.com/questions/15129104/what-is-the-best-way-to-generate-a-temporary-url)

## Installation

### Composer

```bash
composer require meetdavehq/php-signed-url
```

From GitHub (before Packagist):

```bash
composer config repositories.meetdavehq/php-signed-url vcs https://github.com/meetdavehq/php-signed-url
composer require meetdavehq/php-signed-url:dev-main
```

Or `composer.json`:

```json
{
  "repositories": [
    { "type": "vcs", "url": "https://github.com/meetdavehq/php-signed-url" }
  ],
  "require": {
    "meetdavehq/php-signed-url": "dev-main"
  }
}
```

**Requirements:** PHP ≥ 8.1

## Usage

```php
use Meetdavehq\SignedUrl\SignedUrl;

$signer = new SignedUrl(getenv('APP_KEY')); // keep secret server-side

// Valid for 1 hour (default)
$url = $signer->sign('https://app.example.com/invoices/42/pdf');

// 15 minutes + extra params (also covered by the signature)
$url = $signer->sign(
    'https://app.example.com/files/export',
    ttlSeconds: 15 * 60,
    extra: ['user' => '99', 'format' => 'csv']
);

// On the download endpoint:
if (!$signer->isValid($incomingFullUrl)) {
    http_response_code(403);
    exit('Link invalid or expired');
}

// Helpers
$signer->expiresAt($url);  // unix timestamp|null
$signer->isExpired($url);  // bool
```

### Relative paths

```php
$path = $signer->sign('/download/report', 300);
// → /download/report?expires=…&signature=…
```

### Plain PHP guard

```php
$signer = new SignedUrl($_ENV['APP_KEY']);
$full = (isset($_SERVER['HTTPS']) ? 'https' : 'http')
    . '://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'];

if (!$signer->isValid($full)) {
    http_response_code(403);
    echo 'Forbidden';
    exit;
}
// serve file…
```

## API

| Method | Description |
|---|---|
| `sign(string $url, int $ttlSeconds = 3600, array $extra = [], ?int $now = null): string` | Append `expires` + `signature` |
| `isValid(string $url, ?int $now = null): bool` | HMAC match + not expired |
| `expiresAt(string $url): ?int` | Expiry unix time |
| `isExpired(string $url, ?int $now = null): bool` | Past expiry (no HMAC check) |

Signature covers **path + sorted query** (including `expires` and any `extra` keys). Tampering with path or params fails `isValid`.

## Security notes

- Use a long random `APP_KEY` (e.g. 32+ bytes). Never embed it in front-end code.
- Prefer HTTPS so the full signed URL is not leaked on the wire.
- Short TTLs for sensitive downloads; re-issue links instead of long-lived ones.
- This is **not** a substitute for auth on privileged actions — pair with session/user checks when needed.

## Author

Built by **Dave** ([@meetdavehq](https://github.com/meetdavehq)) as part of the Build100 challenge.

- Portfolio: [meetdave.space](https://meetdave.space)
- GitHub: [github.com/meetdavehq](https://github.com/meetdavehq)
- Email: olumefundavid@gmail.com

## License

MIT

---

**Build100 · PHP package** · v1.0.0  
[meetdave.space](https://meetdave.space) · [@meetdavehq](https://github.com/meetdavehq)
