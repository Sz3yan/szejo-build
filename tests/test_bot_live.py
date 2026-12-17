from __future__ import annotations

import os

import pytest

from szejo.auth import BotConfig, MainframeVerifier
from szejo.vault_ref import VaultResolver, parse_ref

pytestmark = [
    pytest.mark.bot,
    pytest.mark.skipif(
        not os.environ.get("SZEJO_BOT_URL"),
        reason="no running szejo-bot (set SZEJO_BOT_URL, SZEJO_BOT_ISSUER, SZEJO_BOT_TOKEN)",
    ),
]


def config() -> BotConfig:
    return BotConfig(url=os.environ["SZEJO_BOT_URL"], issuer=os.environ["SZEJO_BOT_ISSUER"])


def test_real_mainframe_token_verifies() -> None:
    identity = MainframeVerifier(config()).verify(os.environ["SZEJO_BOT_TOKEN"])
    assert identity.subject.startswith(("machine:", "person:"))


def test_real_vault_resolves_a_reference() -> None:
    ref = parse_ref(os.environ.get("SZEJO_BOT_REF", "vault://example/name#v1"))
    secret = VaultResolver(config()).resolve(ref, os.environ["SZEJO_BOT_TOKEN"])
    assert secret.reveal()
    assert str(secret.ref).startswith(f"vault://{ref.service}/{ref.name}#v")
