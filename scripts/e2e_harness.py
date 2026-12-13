"""Run a disposable SQLite TRUSTMESH API for Playwright source E2E tests.

This harness deliberately disables Compellio and uses a temporary database and
storage directory. It must never point at an operator or production database.
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
import tempfile
from pathlib import Path

FRONTEND_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'"
)


def run(host: str, port: int) -> None:
    repository = Path(__file__).resolve().parents[1]
    backend = repository / "backend"
    sys.path.insert(0, str(backend))

    with tempfile.TemporaryDirectory(prefix="trustmesh-e2e-") as temporary:
        root = Path(temporary)
        database = root / "e2e.sqlite3"
        storage = root / "storage"
        storage.mkdir()
        os.environ.update({
            "ENVIRONMENT": "test",
            "SECRET_KEY": secrets.token_urlsafe(48),
            "DATABASE_URL": f"sqlite:///{database.as_posix()}",
            "STORAGE_DIR": str(storage),
            "EMAIL_BACKEND": "disabled",
            "RATE_LIMIT_ENABLED": "false",
            "REGISTRATION_OPEN": "true",
            "SESSION_COOKIE_SECURE": "false",
            "ALLOWED_ORIGINS": f"http://{host}:{port}",
            "PUBLIC_BASE_URL": f"http://{host}:{port}",
            "COMPELLIO_BASE_URL": "",
            "COMPELLIO_API_KEY": "",
            "COMPELLIO_API_KEY_HEADER": "",
            "COMPELLIO_BLOCKCHAIN_RPC_URL": "",
        })

        import app.models  # noqa: F401  load every model before creating the isolated schema
        import uvicorn
        from fastapi import HTTPException
        from fastapi.responses import FileResponse
        from fastapi.staticfiles import StaticFiles
        from app.core.db import Base, get_engine, reset_engine
        from app.main import app

        frontend_dist = repository / "frontend" / "dist"
        index_file = frontend_dist / "index.html"
        assets_dir = frontend_dist / "assets"
        if not index_file.is_file() or not assets_dir.is_dir():
            raise RuntimeError("Build the frontend first: run `npm run build` in frontend/.")
        Base.metadata.create_all(get_engine())
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="e2e-assets")

        @app.get("/", include_in_schema=False)
        def frontend_index():
            return FileResponse(index_file, headers={"Content-Security-Policy": FRONTEND_CSP})

        @app.get("/{frontend_path:path}", include_in_schema=False)
        def frontend_route(frontend_path: str):
            if frontend_path == "api" or frontend_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API route not found")
            candidate = (frontend_dist / frontend_path).resolve()
            try:
                candidate.relative_to(frontend_dist.resolve())
            except ValueError:
                raise HTTPException(status_code=404, detail="File not found") from None
            if candidate.is_file():
                return FileResponse(candidate, headers={"Content-Security-Policy": FRONTEND_CSP})
            return FileResponse(index_file, headers={"Content-Security-Policy": FRONTEND_CSP})

        print("TRUSTMESH E2E: same-origin frontend/API; temporary SQLite and storage; Compellio disabled.", flush=True)
        try:
            uvicorn.run(app, host=host, port=port, log_level="warning", access_log=False)
        finally:
            reset_engine()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8010)
    args = parser.parse_args()
    run(args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
