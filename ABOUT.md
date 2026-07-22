# About php-signed-url

## The problem

SaaS apps need links that work for a short time only — invoice PDFs, password resets, one-click download tokens. Teams often:

- Invent random tokens stored in a DB for every file
- Forget to check expiry on the server
- Sign only part of the URL so an attacker can change `file=` or `user=` and keep a valid signature
- Paste the secret into front-end code

Stack Overflow is full of “how do I make a temporary download URL?” threads with incomplete HMAC recipes.

## What this solves

A small, framework-agnostic PHP library that:

1. **Signs** a URL with HMAC (`expires` + `signature` query params)
2. **Covers path + sorted query** so param tampering fails verification
3. **Expires** automatically after a TTL you choose
4. Exposes `isValid`, `expiresAt`, and `isExpired` for middleware-style guards

You keep a server-side secret (`APP_KEY`). No database required for the signature itself.

## Who it’s for

PHP SaaS, billing tools, CMS downloads, magic login links — Laravel, plain PHP, or any framework.

## Author

Dave · [meetdave.space](https://meetdave.space) · [@meetdavehq](https://github.com/meetdavehq) · Build100
