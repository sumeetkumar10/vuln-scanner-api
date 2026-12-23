import logging
import traceback


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=level.upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def traceback_without_messages(exc: BaseException) -> str:
    """The traceback of ``exc`` and its causes with error types only.

    Messages often quote the value that caused the error, which can be uploaded text (with
    credentials in URLs) or the body of an advisory.
    """
    return _describe(exc, set())


def _describe(exc: BaseException, seen: set[int]) -> str:
    seen.add(id(exc))  # `raise a from b` can make a chain that leads back to itself
    parts: list[str] = []
    cause = exc.__cause__ or (None if exc.__suppress_context__ else exc.__context__)
    if cause is not None and id(cause) not in seen:
        parts += [_describe(cause, seen), "\nwhich led to:\n\n"]
    parts += traceback.format_tb(exc.__traceback__)
    parts.append(f"{type(exc).__module__}.{type(exc).__qualname__}\n")
    if isinstance(exc, BaseExceptionGroup):
        for number, member in enumerate(exc.exceptions, 1):
            parts += [f"\nmember {number}:\n\n", _describe(member, seen)]
    return "".join(parts)
