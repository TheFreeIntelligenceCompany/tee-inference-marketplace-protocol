# Temporary: names failing and hanging tests in the CI log. Removed once the run passes.
import faulthandler
import sys

import pytest


def pytest_runtest_logreport(report):
    if report.failed:
        print(f"\nFAILNAME {report.nodeid}\n{str(report.longrepr)[-3000:]}", file=sys.__stderr__, flush=True)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item):
    faulthandler.dump_traceback_later(240, file=sys.__stderr__)
    print(f"\nSTART {item.nodeid}", file=sys.__stderr__, flush=True)
    yield
    print(f"\nEND {item.nodeid}", file=sys.__stderr__, flush=True)
    faulthandler.cancel_dump_traceback_later()
