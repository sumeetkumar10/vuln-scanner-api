from sqlalchemy import event
from sqlalchemy.engine import ExceptionContext
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)


def create_engine(database_url: str, *, echo: bool = False) -> AsyncEngine:
    """Errors and logs of this engine never contain the values of a query."""
    engine = create_async_engine(database_url, echo=echo, pool_pre_ping=True, hide_parameters=True)
    event.listen(engine.sync_engine, "handle_error", _remove_values)
    return engine


def create_sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


def _remove_values(context: ExceptionContext) -> None:
    """Replace the messages of a failed query with the error's type, SQLSTATE and constraint.

    ``hide_parameters`` covers only what SQLAlchemy adds. PostgreSQL quotes the row ("Failing row
    contains ...") and asyncpg quotes the argument it refused. A traceback shows the whole chain, so
    each exception in it is changed, not only the last one.
    """
    if context.sqlalchemy_exception is None or context.statement is None:
        return  # not an error of a query, e.g. no connection
    wrapped = context.original_exception  # SQLAlchemy's version of the driver's error
    driver = wrapped.__cause__ or wrapped
    message = type(driver).__name__
    for label, attribute in (("SQLSTATE", "sqlstate"), ("constraint", "constraint_name")):
        if value := getattr(driver, attribute, None):
            message += f", {label} {value}"
    for exc in (context.sqlalchemy_exception, wrapped, driver):
        exc.args = (message,)
        for attribute in ("detail", "hint"):  # asyncpg appends these to the message
            if getattr(exc, attribute, None):
                setattr(exc, attribute, None)
