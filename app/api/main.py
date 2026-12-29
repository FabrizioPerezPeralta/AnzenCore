import inspect
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.config.settings import ApiSettings
from app.api.routes import analizar, chat, health, reports
from app.api.limiter import limiter
from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler
from slowapi.middleware import SlowAPIMiddleware


def create_app():
    fastapi_kwargs: dict[str, Any] = {"title": ApiSettings.app_name}
    if "telemetry" in inspect.signature(FastAPI.__init__).parameters:
        fastapi_kwargs["telemetry"] = {"tracing": False, "metrics": False, "logs": False}
    api = FastAPI(**fastapi_kwargs)
    api.state.limiter = limiter
    api.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    api.add_middleware(SlowAPIMiddleware)

    api.add_middleware(
        CORSMiddleware,
        allow_origins=ApiSettings.cors_origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    api.include_router(health.router, prefix=ApiSettings.api_prefix)
    api.include_router(reports.router, prefix=ApiSettings.api_prefix)
    api.include_router(chat.router, prefix=ApiSettings.api_prefix)
    api.include_router(analizar.router)
    return api


app = create_app()
