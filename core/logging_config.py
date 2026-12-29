"""Application logging setup.

uvicorn configures only *its own* loggers (``uvicorn``, ``uvicorn.error``,
``uvicorn.access``). Unless something else configures the root logger, every
``logger.info(...)`` in this application is discarded by Python's last-resort
handler, which only prints WARNING and above.

That silent drop mattered in practice: the demo OTP code is written with
``logger.info`` in :func:`security.otp.send_otp_email`, so a demo student was
told "a verification code has been sent" while the code never appeared
anywhere. The same applied to the startup session purge and any other
informational line.

The configuration is deliberately conservative: it only acts when nothing has
configured logging yet, so a deployment that passes ``--log-config`` to uvicorn,
runs under gunicorn, or has pytest capturing logs keeps full control.
"""

import logging
import sys

_DEFAULT_FORMAT = "%(levelname)s:     %(name)s - %(message)s"


def configure_logging(level: str | int = "INFO") -> bool:
    """Install a stderr handler on the root logger if none is configured.

    Returns ``True`` when this call installed the handler and ``False`` when an
    existing configuration was left untouched.
    """
    root = logging.getLogger()
    if root.handlers:
        return False

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(_DEFAULT_FORMAT))
    root.addHandler(handler)
    root.setLevel(level)
    return True
