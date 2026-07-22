<?php

require_once dirname(__DIR__) . '/src/SignedUrl.php';

use Meetdavehq\SignedUrl\SignedUrl;

// In production: load from env, e.g. $_ENV['APP_KEY']
$signer = new SignedUrl(getenv('APP_KEY') ?: 'change-me-in-production');

// Invoice download link valid for 15 minutes
$url = $signer->sign(
    'https://billing.example.com/invoices/INV-1001/download',
    ttlSeconds: 15 * 60,
    extra: ['user' => '42']
);

echo "Signed URL:\n{$url}\n\n";

if ($signer->isValid($url)) {
    echo "Valid until: " . date('c', (int) $signer->expiresAt($url)) . PHP_EOL;
} else {
    echo "Invalid or expired\n";
}

// Middleware-style check on incoming request
// $incoming = ($_SERVER['REQUEST_SCHEME'] ?? 'https') . '://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'];
// if (!$signer->isValid($incoming)) { http_response_code(403); exit('Forbidden'); }
