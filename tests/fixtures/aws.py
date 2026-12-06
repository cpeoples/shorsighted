"""Moto fixtures for the AWS tests, registered in tests/unit/conftest.py."""

from __future__ import annotations

from collections.abc import Iterator

import boto3
import pytest
from moto import mock_aws

REGION = "us-east-1"
ACCOUNT = "123456789012"


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch) -> Iterator[boto3.session.Session]:
    # monkeypatch restores the environment, so fake credentials don't leak into other tests.
    for name, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_SESSION_TOKEN", "testing"),
        ("AWS_DEFAULT_REGION", REGION),
    ):
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    with mock_aws():
        yield boto3.session.Session(region_name=REGION)


@pytest.fixture
def mutations() -> Iterator[list[str]]:
    """Every AWS operation called through *any* boto3 client during the test.

    This is independent of ShorSighted's own guard: it hooks botocore's global
    event system so a missing guard would still be caught.
    """
    calls: list[str] = []

    def record(model, **_):  # type: ignore[no-untyped-def]
        calls.append(model.name)

    import botocore.session

    original = botocore.session.Session.create_client

    def create_client(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        client = original(self, *args, **kwargs)
        client.meta.events.register("before-call.*.*", record)
        return client

    botocore.session.Session.create_client = create_client  # type: ignore[method-assign]
    try:
        yield calls
    finally:
        botocore.session.Session.create_client = original  # type: ignore[method-assign]
