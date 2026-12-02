import pytest

from powerlock import KdfParams

# Cheap Argon2id parameters so the suite runs in seconds (the format allows them).
FAST_KDF = KdfParams(m_kib=64, t=1, p=1)
PASSWORD = "Correct-Horse-9!"


@pytest.fixture
def fast_kdf():
    return FAST_KDF


@pytest.fixture
def password():
    return PASSWORD
