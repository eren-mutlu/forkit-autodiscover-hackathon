"""Entry point: ``python -m autodiscover`` in a checkout, ``autodiscover`` once installed."""
import sys


def main() -> int:
    try:
        from ._app.cli import main as run  # installed: the wheel ships src/ as autodiscover/_app
    except ModuleNotFoundError as exc:
        if not (exc.name or "").startswith(f"{__package__}._app"):
            raise
        from src.cli import main as run  # source checkout
    return run()


if __name__ == "__main__":
    sys.exit(main())
