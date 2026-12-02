"""fetch_nvd - fetch delta CVE JSON exports from the NVD API."""

__all__ = ["fetch_nvd_delta", "main"]
__version__ = "0.1.0"


def __getattr__(name):
    # Lazy import so `python -m fetch_nvd.verify` works in the air gap without `requests` installed.
    if name in __all__:
        from . import cli

        return getattr(cli, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
