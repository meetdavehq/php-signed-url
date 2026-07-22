# Security

- Store the signing secret in environment variables (`APP_KEY`), never in the repo.
- Rotate secrets carefully: old signed links become invalid when the secret changes.
- Use short TTLs for invoice PDFs, password resets, and one-time downloads.
- Always verify with `isValid()` on the server that serves the resource.
