"""Obviously fake values, assembled at runtime so no literal secret-shaped string sits in the repo."""

from repo_scan.rules import bip39_words


def aws_key() -> str:
    return "AKIA" + "IOSFODNN7" + "EXAMPLE"


def github_token() -> str:
    return "ghp_" + "a1B2c3D4" * 5


def stripe_key() -> str:
    return "sk_" + "live_" + "A1b2C3d4E5f6G7h8I9j0"


def slack_token() -> str:
    return "xox" + "b-" + "1234567890-abcdefghij"


def xai_key() -> str:
    return "xai-" + "Zy9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe" + "DcBaQwErTy"


def pem_header() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


def wif_key() -> str:
    return "5" + "Hu" * 25


def seed_phrase(n: int = 12) -> str:
    return " ".join(sorted(bip39_words())[100 : 100 + n])


def private_ip() -> str:
    return ".".join(["192", "168", "1", "20"])


def private_ip_10() -> str:
    return ".".join(["10", "4", "5", "6"])


def internal_host() -> str:
    return "db1." + "internal"


def email(local: str = "alice", domain: str = "corp-mail.test") -> str:
    return local + "@" + domain


def secret_value() -> str:
    return "Qx7" + "rT2mZ9" + "kP4wL8"


def assignment(name: str = "api_key", value: str | None = None, quote: str = '"') -> str:
    return f"{name} = {quote}{value or secret_value()}{quote}"
