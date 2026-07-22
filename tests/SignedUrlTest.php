<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/SignedUrl.php';

use Meetdavehq\SignedUrl\SignedUrl;

function assert_true(bool $c, string $m): void
{
    if (!$c) {
        fwrite(STDERR, "FAIL: $m\n");
        exit(1);
    }
    echo "PASS: $m\n";
}

$signer = new SignedUrl('test-secret-key');
$now = 1_700_000_000;

$signed = $signer->sign('https://app.example.com/invoices/42/pdf', 3600, [], $now);
assert_true(str_contains($signed, 'expires='), 'has expires');
assert_true(str_contains($signed, 'signature='), 'has signature');
assert_true($signer->isValid($signed, $now), 'valid at sign time');
assert_true($signer->isValid($signed, $now + 3599), 'valid just before expiry');
assert_true(!$signer->isValid($signed, $now + 3601), 'invalid after expiry');
assert_true($signer->expiresAt($signed) === $now + 3600, 'expiresAt');
assert_true(!$signer->isExpired($signed, $now), 'not expired yet');
assert_true($signer->isExpired($signed, $now + 3601), 'expired after ttl');

// Tamper path
$tampered = str_replace('/42/', '/99/', $signed);
assert_true(!$signer->isValid($tampered, $now), 'rejects path tamper');

// Tamper query
$withExtra = $signer->sign('https://app.example.com/dl', 60, ['file' => 'report.csv'], $now);
assert_true($signer->isValid($withExtra, $now), 'extra params signed');
$hacked = preg_replace('/file=report\.csv/', 'file=secret.csv', $withExtra) ?? '';
assert_true(!$signer->isValid($hacked, $now), 'rejects query tamper');

// Relative URL
$rel = $signer->sign('/files/export', 120, [], $now);
assert_true($signer->isValid($rel, $now), 'relative URL ok');

// Wrong secret
$other = new SignedUrl('other-secret');
assert_true(!$other->isValid($signed, $now), 'wrong secret fails');

// Missing signature
assert_true(!$signer->isValid('https://app.example.com/x?expires=' . ($now + 10), $now), 'missing sig');

// Empty secret rejected
try {
    new SignedUrl('');
    assert_true(false, 'empty secret should throw');
} catch (InvalidArgumentException) {
    assert_true(true, 'empty secret throws');
}

// Bad ttl
try {
    $signer->sign('https://x.test/a', 0, [], $now);
    assert_true(false, 'ttl 0 should throw');
} catch (InvalidArgumentException) {
    assert_true(true, 'ttl 0 throws');
}

echo "\nAll tests passed.\n";
