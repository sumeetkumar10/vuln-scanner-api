"""Unique secrets in URLs of every shape, for the redaction tests (F18)."""

import random

SEPARATORS = [
    "",
    "@",
    ":",
    "/",
    "#",
    "?",
    "%40",
    "%3A",
    "://",
    "//",
    "\\",
    "&",
    "=",
    "+",
    "~",
    "[",
    "é",
]


class Secret:
    """Two unique halves around a character that can confuse a URL parser."""

    def __init__(self, tag: str, separator: str = "") -> None:
        self.halves = (f"Zq{tag}Kx", f"Vw{tag}Jy")
        self.text = separator.join(self.halves)


def make_secret(rng: random.Random, number: int) -> Secret:
    return Secret(f"{number:05}", rng.choice(SEPARATORS))


def leaked(secret: Secret, text: str) -> bool:
    lowered = text.lower()
    return any(half.lower() in lowered for half in secret.halves)


def urls_with_secret(secret: Secret, rng: random.Random) -> list[str]:
    scheme = rng.choice(["https", "HTTP", "git+https", "git+ssh", "ssh", "ftp", "x-y.z"])
    host = rng.choice(["h.example", "h.example:8443", "[::1]", "localhost", "10.0.0.1"])
    path = rng.choice(["", "/", "/a/b.git", "/@s/p", "/a.git@v1", "/a.whl#egg=a", "/a?b=c"])
    s = secret.text
    plain = secret.halves[0]
    return [
        f"{scheme}://user:{s}@{host}{path}",
        f"{scheme}://:{s}@{host}{path}",
        f"{scheme}://git:{s}@{host}{path}",
        f"{scheme}://{plain}@{host}{path}",
        f"{scheme}://{plain}:x@{host}{path}",
        f"{scheme}://user:{'x' * 3_000}{s}@{host}{path}",
        f"{scheme}://user:{s}{'x' * 3_000}@{host}{path}",
        f"{scheme}://user:{s}@",
        f"{scheme}://user:{s}@[bad{path}",
        f"{scheme}://{host}/a?token={plain}",
        f"{scheme}://{host}/a#token={plain}",
        f"{scheme}://{host}/a#egg=a&token={plain}",
        f"{scheme}://u:{s}@{host}/a,{scheme}://u:{s}@{host}{path}",
    ]
