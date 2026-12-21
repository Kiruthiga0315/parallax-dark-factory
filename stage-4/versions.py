import re
from functools import lru_cache

from contract import invalid


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
CORE = rf"{NUMBER}\.{NUMBER}\.{NUMBER}"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(CORE)
WREN = re.compile(rf"({CORE})(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?")
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
CRANE_RUN = re.compile(r"([^0-9]*)([0-9]*)")
LONG_RUN = re.compile(r"[0-9]{10}")
SUFFIX_RANK = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CRANE_ORDER = {"~": 0, ".": 123, "+": 124}


def ecosystem(value):
    if value not in ECOSYSTEMS:
        invalid("The package ecosystem is invalid.")
    return value


def numbers(value):
    return tuple(map(int, value.split(".")))


def crane_part(text):
    runs = []
    for non_digits, digits in CRANE_RUN.findall(text):
        if not non_digits and not digits:
            continue
        # Ending the text run sorts after a tilde and before all other characters.
        order = tuple(CRANE_ORDER.get(char, ord(char)) for char in non_digits) + (1,)
        runs.append((order, int(digits or "0")))
    # There is always a first run. Subsequent real runs have a nonempty text
    # portion, so this final pair compares correctly against a longer part.
    runs.append(((1,), 0))
    return tuple(runs)


@lru_cache(maxsize=16384)
def version_key(name, text):
    if name == "plain":
        if PLAIN.fullmatch(text):
            return numbers(text)
    elif name == "wren":
        match = WREN.fullmatch(text)
        if match:
            core, prerelease = match.groups()
            identifiers = []
            for part in prerelease.split(".") if prerelease is not None else ():
                if part.isdigit():
                    if not re.fullmatch(NUMBER, part):
                        invalid("A numeric Wren prerelease identifier is invalid.")
                    identifiers.append((1, int(part)))
                else:
                    identifiers.append((0, part))
            return numbers(core), prerelease is None, tuple(identifiers)
    elif name == "heron":
        match = HERON.fullmatch(text)
        if match:
            epoch, release, suffix, serial = match.groups()
            components = numbers(release)
            return int(epoch or "0"), components + (0,) * (5 - len(components)), SUFFIX_RANK[suffix], int(serial or "0")
    elif name == "crane":
        match = CRANE.fullmatch(text)
        if match:
            epoch, upstream, revision = match.groups()
            revision = revision or "0"
            if LONG_RUN.search(upstream) is None and LONG_RUN.search(revision) is None:
                return int(epoch or "0"), crane_part(upstream), crane_part(revision)
    invalid("The version is invalid for its ecosystem.")


def checked_version(name, text):
    if type(text) is not str or len(text) > 64:
        invalid("A version must be a string of at most 64 characters.")
    return version_key(name, text)
