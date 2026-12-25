# Contributing to `locomo.keylocker`

Thank you for contributing to **LocomoIndonesia / `locomo.keylocker`**!

## Development Workflow

1. **Branching:** Target feature branches against `dev` (never push unverified changes directly to `main`).
2. **Backend (Python 3.12 + FastAPI):**
   - Keep dependencies strictly minimal and pinned in `backend/requirements.txt`.
   - Every SQL query MUST be parameterized (zero string concatenation).
   - Every new state-changing Web UI route MUST require `require_authenticated_csrf`.
   - Every new machine route MUST enforce `require_agent_token`, `check_mode(...)`, `check_item_access(...)`, and `scrub_text(...)`.
3. **Frontend (React + Vite + TypeScript + Tailwind):**
   - **Zero External CDN** — all styles, fonts, and icons must be bundled offline into `backend/static/`.
   - Never store auth tokens in `localStorage` / `sessionStorage`.
   - Never use `dangerouslySetInnerHTML`, `innerHTML`, `alert()`, `confirm()`, or `prompt()`.
4. **Testing (Mandatory Gate):**
   ```bash
   cd frontend && npm run build && cd ..
   ./scripts/start.sh
   docker exec locomo-keylocker python3 -m pytest -v app/tests
   ```
   All security & red-team tests must pass 100% before opening a pull request.
