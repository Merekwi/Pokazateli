# Pokazateli Assistent

Isolated Telegram training-report mini-app hosted alongside TG Assis without changing TG Assis runtime code.

- Frontend: `frontend/pokazateli/` (published by the existing GitHub Pages workflow because it already deploys the entire `frontend/` directory).
- Backend: Neon Function `pokazateli` on project `ai-telegram-assistant`, branch `main`.
- The backend creates only `pokazateli_*` tables.
- It uses its own `PANEL_PASSWORD`, `SESSION_SECRET`, `TOKEN_ENCRYPTION_KEY`, and `ALLOWED_ORIGINS` environment values. It does not read or change TG Assis bot credentials.

The deployed Function source is `index.js`; package dependency is `postgres`. Do not merge this Function into `tgassis` or modify the existing TG Assis webhook.
