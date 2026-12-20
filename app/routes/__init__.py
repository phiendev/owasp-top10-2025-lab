"""Route modules, grouped by the OWASP Top 10:2025 category they demonstrate."""

from . import access, auth, errors, general, injection, integrity, misconfig, reset

BLUEPRINTS = (
    general.bp,
    access.bp,
    misconfig.bp,
    auth.bp,
    injection.bp,
    reset.bp,
    integrity.bp,
    errors.bp,
)


def register_routes(app) -> None:
    for bp in BLUEPRINTS:
        app.register_blueprint(bp)
