"""FastAPI app: starts the syslog listener, serves the API under /api and the dashboard at /.

Run from the Backend folder:  uvicorn app.main:app
"""
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles

from app import config
from app.database import init_db
from app.pipeline import Pipeline
from app.routers import router
from app.syslog_server import SyslogListener

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
STATIC_DIR = Path(__file__).resolve().parent / "static"

# Log lines are attacker-controlled text. Besides never inserting them as HTML, the dashboard is
# served with a strict Content-Security-Policy so injected markup could not run scripts anyway.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    listener = None
    if config.SYSLOG_ENABLED:
        listener = SyslogListener(Pipeline(), config.SYSLOG_HOST, config.SYSLOG_PORT,
                                  config.SYSLOG_ALLOWED_SENDERS, config.QUEUE_MAX_SIZE)
        listener.start()
    app.state.listener = listener
    yield
    if listener is not None:
        listener.stop()


app = FastAPI(
    title="SIEM Simulator",
    version="1.0.0",
    description="Syslog ingestion, threat-intel enrichment, detection rules and search.",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.startswith(("/docs", "/redoc")):  # Swagger UI loads its own scripts
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    return response


app.include_router(router)
app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="dashboard")
