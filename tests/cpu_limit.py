"""CPU time limits for the tests that check that hostile input stays fast."""

import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager


@contextmanager
def cpu_limit(seconds: float) -> Iterator[None]:
    """Fail if the block needs more CPU time. Coverage, if it is running, is paused meanwhile."""
    tracer = sys.gettrace()
    if tracer is not None:
        sys.settrace(None)
    start = time.process_time()
    try:
        yield
    finally:
        elapsed = time.process_time() - start
        if tracer is not None:
            sys.settrace(tracer)
    assert elapsed < seconds
