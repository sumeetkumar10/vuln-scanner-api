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


_KNOWN_SCHEMES = ["https", "HTTP", "ftp", "sftp", "ssh", "git+https", "Git+SSH"]
SCHEMES = [*_KNOWN_SCHEMES, "git", "file", "git+file", "x-y.z"]
PREFIXES = ["", "file:", "npm:"]
SLASHES = ["/", "//", "///", "////", "\\", "\\\\", "\\\\\\", "\\\\\\\\", "/\\", "\\//"]
WRAPPERS = ["{}", "'{}'", '"{}"', "`{}`", "({})", "[{}]", "{{}}", "<{}>"]
WRAPPERS += ["a={}", "a=={}", "a,{}", "a[b]=={},c", "['{}', '{}']", "{},{}", "a @ {}", "x {}: bad"]


def random_url(secret: Secret, rng: random.Random) -> tuple[str, str]:
    """(kind, text): any prefix, scheme or none, number of slashes, place of the secret, wrapper.

    Leaves out what can't be told from a normal path or package: a token without a password after
    one slash ("/token@host", "file:/token@host") and a query after a path ("/a?b").
    """
    prefix = rng.choice(PREFIXES)
    scheme = rng.choice([*SCHEMES, "", "", ""])
    slashes = rng.choice(["", *SLASHES] if scheme in _KNOWN_SCHEMES else SLASHES)
    host = rng.choice(["h.example", "h.example:8443", "[::1]", "localhost", "10.0.0.1", "host"])
    path = rng.choice(["", "/", "/a/b.git", "/@s/p", "/a.git@v1", "/a.whl#egg=a", "/a?b=c"])
    s, plain = secret.text, secret.halves[0]
    places = {"password": f"user:{s}@{host}{path}", "only password": f":{s}@{host}{path}"}
    places["git password"] = f"git:{s}@{host}{path}"
    is_path = scheme in ("", "file", "git+file") and len(slashes) == 1
    if not is_path:
        places["token"] = f"{plain}@{host}{path}"
        places["query"] = f"{host}/a?token={plain}"
        places["fragment"] = f"{host}/a#token={plain}"
    place = rng.choice(list(places))
    wrapper = rng.choice(WRAPPERS)
    url = f"{prefix}{scheme}{':' if scheme else ''}{slashes}{places[place]}"
    kind = f"{prefix or '-'} {scheme or 'no scheme'} {len(slashes)} slashes, {place}, {wrapper}"
    return kind, wrapper.replace("{}", url)
