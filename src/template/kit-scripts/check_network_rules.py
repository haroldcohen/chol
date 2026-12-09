#!/usr/bin/env python3
"""Check the hosts, IP ranges, URLs and HTTP paths of a sandbox's network rules.

Looks for values that could trick the policy or the scripts that apply it:
homoglyphs and punycode, invisible and bidi characters, control characters,
CRLF and shell metacharacters, IP obfuscation, URL parser tricks, path traversal
and multiple encodings. It never contacts a host: every check is local.

The same checks run on two inputs:

    python3 -I check_network_rules.py config FILE.toml [FILE.toml ...]
        Sandbox config files (make-sandbox.sh, before generating). Reads
        [policy.network.*], [tools.*.network] and [project.vcs] url.
        Requires Python 3.11+ (tomllib).
    python3 -I check_network_rules.py register FILE.toml [FILE.toml ...]
        Register files (make-sandbox.sh, before generating): every url and alias
        of every topic, every host and IP range of every network group.
        Requires Python 3.11+ (tomllib).
    python3 -I check_network_rules.py policy scripts/sbx-policy.sh
        A rendered policy script: the rule arrays it applies (sbx-policy.sh
        before adding rules, sbx-create.sh, agent.sh before starting).
    python3 -I check_network_rules.py rules RULES_FILE
        A rules file (`render_config.py query network-rules`, used by the chol
        commands): NUL-terminated "decision|host" and "decision|host|METHOD|path".

Exit code: 0 no problem, 1 problems found (listed on stderr), 2 usage error.
Standard library only, Python 3.10+, no project-specific value: portable as is.
Other scripts can import it and call check_values() on their own Value tuples.
"""

from __future__ import annotations

import ipaddress
import re
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import chain, dropwhile, takewhile
from pathlib import Path
from typing import Any, Literal, TypeVar

T = TypeVar("T")
Kind = Literal["host", "network", "url", "path"]
KINDS: tuple[Kind, ...] = ("host", "network", "url", "path")


# --- Domain types -------------------------------------------------------------


@dataclass(frozen=True)
class Value:
    """One value to check, and where it comes from."""

    kind: Kind
    text: str
    source: str
    location: str


@dataclass(frozen=True)
class Problem:
    """A value that failed a check, or an input that could not be read."""

    source: str
    location: str
    message: str

    def __str__(self) -> str:
        return f"{self.source}: {self.location}: {self.message}"


Problems = tuple[Problem, ...]


def whole(text: str) -> str:
    """The whole value (default part of a value a check looks at)."""
    return text


@dataclass(frozen=True)
class Check:
    """A pattern that must not match (the checked part of) a value of the given kinds."""

    message: str
    pattern: re.Pattern[str]
    kinds: frozenset[Kind]
    part: Callable[[str], str] = whole


@dataclass(frozen=True)
class Parsed:
    """Values read from an input, and the problems found while reading it."""

    values: tuple[Value, ...]
    problems: Problems


# --- Functional helpers -------------------------------------------------------


def flatten(groups: Iterable[Iterable[T]]) -> tuple[T, ...]:
    """Concatenate groups into one tuple."""
    return tuple(chain.from_iterable(groups))


def combine(parts: Iterable[Parsed]) -> Parsed:
    """All values and problems of several parts."""
    collected = tuple(parts)
    return Parsed(flatten(part.values for part in collected), flatten(part.problems for part in collected))


def problem_at(value: Value, message: str) -> Problems:
    """A single problem on this value."""
    return (Problem(value.source, value.location, f"{message}: {value.text!r}"),)


# --- Patterns -----------------------------------------------------------------
# Not used, because they don't apply to network rules: absolute paths (HTTP paths
# are absolute), Windows reserved names, NTFS streams, trailing dots, 8.3 names.

PUNYCODE_RE = re.compile(r"(?<![a-z0-9-])xn--[a-z0-9](?:[a-z0-9-]{0,59}[a-z0-9])?(?![a-z0-9-])", re.I)
CYRILLIC_RE = re.compile(r"[Ѐ-ӿԀ-ԯᲀ-᲏ⷠ-ⷿꙀ-ꚟ\U0001E030-\U0001E08F]+")
EMOJI_INJECTION_RE = re.compile(
    r"[\U0001F000-\U0001FAFF⌀-⏿☀-➿⬀-⯿〰〽㊗㊙"
    r"‍⃣︎️\U000E0000-\U000E007F\U000E0100-\U000E01EF]+"
)
# CRLF / header injection (raw, URL-encoded, double-encoded, Unicode-truncation bypass, escaped)
CRLF_RE = re.compile(r"[\r\n\x85  ]|%(?:25)*0[ad]|%e5%98%8[ad]|%c4%8[ad]|\\[rn]", re.I)
# Dangerous URL schemes (also catches leading control chars/whitespace used to bypass filters)
DANGEROUS_SCHEME_RE = re.compile(
    r"^[\x00-\x20]*(?:javascript|vbscript|data|file|gopher|dict|ldap|jar|netdoc|php|expect):", re.I
)
# Parser confusion: userinfo "@" or backslash in the authority (http://good.com@evil.com, http://evil\good)
URL_AUTHORITY_TRICK_RE = re.compile(r"^[a-z][a-z0-9+.-]*:[\\/]{2}[^/?#]*[@\\]", re.I)
# Double / multiple percent-encoding
DOUBLE_ENCODING_RE = re.compile(r"%25(?:25)*[0-9a-f]{2}", re.I)
# Overlong UTF-8 encodings (filter bypass)
OVERLONG_UTF8_RE = re.compile(r"%(?:c0|c1)%[89ab][0-9a-f]|%e0%80%[89ab][0-9a-f]|%f0%80%80%[89ab][0-9a-f]", re.I)
# SSRF IP obfuscation on a hostname (hex, decimal, octal, short form, IPv4-mapped IPv6)
IP_OBFUSCATION_RE = re.compile(
    r"^(?:0x[0-9a-f]+(?:\.|$)|\d{9,10}$|(?:\d+\.)?\d+\.\d+$|.*(?:^|\.)0[0-7]+(?:\.|$)"
    r"|\[?(?:::ffff:|0:0:0:0:0:ffff:)[0-9a-f.:]+\]?$)",
    re.I,
)
# Unicode dots that IDNA normalizes to "."
IDN_DOT_RE = re.compile(r"[。．｡]")
# Fullwidth ASCII and math alphanumerics (homoglyphs that NFKC folds to ASCII)
FULLWIDTH_HOMOGLYPH_RE = re.compile(r"[！-～\U0001D400-\U0001D7FF]")
# Bidi controls (Trojan Source, RTLO "gpj.exe")
BIDI_RE = re.compile(r"[؜‎‏‪-‮⁦-⁩]")
# Zero-width and invisible characters
INVISIBLE_RE = re.compile(r"[­͏ᅟᅠ᠎​-‍⁠-⁤ㅤ﻿ﾠ]")
# XXE / entity expansion (any ENTITY or DOCTYPE internal subset)
XXE_RE = re.compile(r"<!ENTITY\b|<!DOCTYPE[^>]*\[", re.I)
# Log4Shell-style lookups, including ${${::-j}ndi:...} obfuscation
LOG4SHELL_RE = re.compile(r"\$\{[^\n]{0,100}?(?:jndi|\$\{(?:lower|upper|env|sys|date|::-))", re.I)
# Server-side template injection (Jinja, Twig, EL, ERB, Thymeleaf, Ruby)
SSTI_RE = re.compile(r"\{\{.*?\}\}|\{%.*?%\}|\$\{.*?\}|#\{.*?\}|\*\{.*?\}|<%=?.*?%>", re.S)
# Shell metacharacters / command substitution in values
SHELL_META_RE = re.compile(r"[;&|`<>\r\n]|\$[({]")
# Newline in a single-line value
VALUE_NEWLINE_RE = re.compile(r"[\r\n\x0b\x0c\x85  ]")
# ANSI / OSC escape sequences and C0/C1 control chars (log & terminal injection)
CONTROL_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x9b]"
)
# Leading character read as a formula, or as an option by a CLI ("-" would reach `sbx policy`)
LEADING_TRIGGER_RE = re.compile(r"^[=+\-@\t\r＝＋－＠]")
# Plain traversal, including Tomcat "..;/" variant
TRAVERSAL_RE = re.compile(r"(?:^|[\\/])\.\.(?:;[^\\/]*)?(?:[\\/]|$)")
# Encoded traversal (single, double, overlong UTF-8)
ENCODED_TRAVERSAL_RE = re.compile(
    r"(?:%(?:25)*2e|%c0%ae|%e0%80%ae|\.){2}(?:%(?:25)*(?:2f|5c)|%c0%af|%c1%9c|[\\/])", re.I
)
# Unicode look-alike dots and slashes
UNICODE_PATH_RE = re.compile(r"[․‥…﹒．⁄∕∖⧸⧹﹨／＼]")
# Null byte truncation
NULL_BYTE_RE = re.compile(r"\x00|%(?:25)*00|\\0|\\x00|\\u0000", re.I)
# A host is a name, optionally "*." / "**." and ":port": no URL, userinfo, quote or space
HOST_AUTHORITY_RE = re.compile(r"[@/\\?#\s'\"]")


ALPHABETIC_TLD = re.compile(r"\.[a-z]{2,63}$", re.I)


def host_name(text: str) -> str:
    """The name part of "host" or "host:port"."""
    name, _, port = text.rpartition(":")
    return name if name and port.isdigit() else text


def ip_like_name(text: str) -> str:
    """The host name if it could be read as an IP; "" for a domain name (alphabetic TLD,
    e.g. "0x0.st"), which the IP obfuscation pattern would otherwise flag."""
    name = host_name(text)
    return "" if ALPHABETIC_TLD.search(name) else name


ALL: frozenset[Kind] = frozenset(KINDS)
NAMES: frozenset[Kind] = frozenset({"host", "url"})
PATHS: frozenset[Kind] = frozenset({"path", "url"})
HOST: frozenset[Kind] = frozenset({"host"})
URL: frozenset[Kind] = frozenset({"url"})

CHECKS: tuple[Check, ...] = (
    Check("control character or escape sequence", CONTROL_ESCAPE_RE, ALL),
    Check("line break or CRLF injection", CRLF_RE, ALL),
    Check("line break in a single-line value", VALUE_NEWLINE_RE, ALL),
    Check("null byte", NULL_BYTE_RE, ALL),
    Check("bidi control character", BIDI_RE, ALL),
    Check("invisible character", INVISIBLE_RE, ALL),
    Check("emoji or tag character", EMOJI_INJECTION_RE, ALL),
    Check("shell metacharacter or command substitution", SHELL_META_RE, ALL),
    Check("leading character read as an option or a formula", LEADING_TRIGGER_RE, ALL),
    Check("Log4Shell-style lookup", LOG4SHELL_RE, ALL),
    Check("template injection", SSTI_RE, ALL),
    Check("XML entity declaration", XXE_RE, ALL),
    Check("fullwidth or math homoglyph", FULLWIDTH_HOMOGLYPH_RE, ALL),
    Check("Unicode look-alike dot or slash", UNICODE_PATH_RE, ALL),
    Check("punycode label (possible homoglyph domain)", PUNYCODE_RE, NAMES),
    Check("Cyrillic character (possible homoglyph)", CYRILLIC_RE, NAMES),
    Check("Unicode dot normalized to '.'", IDN_DOT_RE, NAMES),
    Check("URL, userinfo, quote or space in a host", HOST_AUTHORITY_RE, HOST),
    Check("obfuscated IP address", IP_OBFUSCATION_RE, HOST, ip_like_name),
    Check("dangerous URL scheme", DANGEROUS_SCHEME_RE, URL),
    Check("userinfo or backslash in the URL authority", URL_AUTHORITY_TRICK_RE, URL),
    Check("path traversal", TRAVERSAL_RE, PATHS),
    Check("encoded path traversal", ENCODED_TRAVERSAL_RE, PATHS),
    Check("multiple percent-encoding", DOUBLE_ENCODING_RE, PATHS),
    Check("overlong UTF-8 encoding", OVERLONG_UTF8_RE, PATHS),
)


# --- Checks (pure) ------------------------------------------------------------


def is_ip_network(text: str) -> bool:
    """Whether text parses as an IP address or range (host bits allowed)."""
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return False
    return True


def network_problems(value: Value) -> Problems:
    """An IP range must not set host bits (10.0.0.1/8 is ambiguous)."""
    if value.kind != "network":
        return ()
    try:
        ipaddress.ip_network(value.text, strict=True)
    except ValueError as error:
        return problem_at(value, f"invalid IP range ({error})")
    return ()


def port_problems(value: Value) -> Problems:
    """A host's port, if present, is a number from 1 to 65535."""
    if value.kind != "host" or ":" not in value.text:
        return ()
    port = value.text.rpartition(":")[2]
    return () if port.isdigit() and 1 <= int(port) <= 65535 else problem_at(value, "invalid port")


def empty_problems(value: Value) -> Problems:
    """Every value must have content."""
    return problem_at(value, "empty value") if not value.text.strip() else ()


def pattern_problems(checks: Sequence[Check], value: Value) -> Problems:
    """One problem per check whose pattern matches the value."""
    return flatten(
        problem_at(value, check.message)
        for check in checks
        if value.kind in check.kinds and check.pattern.search(check.part(value.text))
    )


def value_problems(value: Value, checks: Sequence[Check] = CHECKS) -> Problems:
    """Everything wrong with one value."""
    return empty_problems(value) + port_problems(value) + network_problems(value) + pattern_problems(checks, value)


def check_values(values: Iterable[Value], checks: Sequence[Check] = CHECKS) -> Problems:
    """Everything wrong with the given values: the entry point for other scripts."""
    return flatten(value_problems(value, checks) for value in values)


def classified(text: str, source: str, location: str) -> Value:
    """A host rule value: an IP address or range, or a host name."""
    return Value("network" if is_ip_network(text) else "host", text, source, location)


# --- Values from a config file (pure, given a parsed TOML document) ----------
# Only reads what is there: types and structure are validated by render_config.py.


def table(document: Mapping[str, Any], *keys: str) -> Mapping[str, Any]:
    """A nested table, or an empty one if a key is missing or not a table."""
    current: Any = document
    for key in keys:
        current = current.get(key) if isinstance(current, Mapping) else None
    return current if isinstance(current, Mapping) else {}


def listed(entries: Any) -> tuple[tuple[int, Any], ...]:
    """(index, entry) of a list, nothing if it isn't one."""
    return tuple(enumerate(entries)) if isinstance(entries, list) else ()


def host_list_values(section: Mapping[str, Any], source: str, location: str) -> tuple[Value, ...]:
    """allow / deny lists of hosts or IP ranges ([...hosts], [...ip])."""
    return tuple(
        classified(text, source, f"{location}.{decision}[{index}]")
        for decision in ("allow", "deny")
        for index, text in listed(section.get(decision))
        if isinstance(text, str)
    )


def http_entry_values(entry: Any, source: str, location: str) -> tuple[Value, ...]:
    """{ host = "...", path = "..." }: the host and the optional path."""
    if not isinstance(entry, Mapping):
        return ()
    host, path = entry.get("host"), entry.get("path")
    return (
        (classified(host, source, f"{location}.host"),) if isinstance(host, str) else ()
    ) + ((Value("path", path, source, f"{location}.path"),) if isinstance(path, str) else ())


def http_section_values(section: Mapping[str, Any], source: str, location: str) -> tuple[Value, ...]:
    """method = [ {host, path}, ... ], for every method of a section."""
    return flatten(
        http_entry_values(entry, source, f"{location}.{method}[{index}]")
        for method, entries in section.items()
        for index, entry in listed(entries)
    )


def url_values(document: Mapping[str, Any], source: str) -> tuple[Value, ...]:
    """[project.vcs] url, checked as a URL."""
    url = table(document, "project", "vcs").get("url")
    return (Value("url", url, source, "project.vcs.url"),) if isinstance(url, str) else ()


def config_values(document: Mapping[str, Any], source: str) -> tuple[Value, ...]:
    """Every network value of a sandbox config, base config or tool catalog."""
    network = table(document, "policy", "network")
    tools = table(document, "tools")
    return flatten(
        (
            host_list_values(table(network, "hosts"), source, "policy.network.hosts"),
            host_list_values(table(network, "ip"), source, "policy.network.ip"),
            flatten(
                http_section_values(
                    table(network, "http", "rules", decision), source, f"policy.network.http.rules.{decision}"
                )
                for decision in ("allow", "deny")
            ),
            flatten(http_section_values(table(tools, name, "network"), source, f"tools.{name}.network") for name in tools),
            url_values(document, source),
        )
    )


# --- Values from a register of sites (pure, given a parsed TOML document) ----


def site_values(entry: Any, source: str, location: str) -> tuple[Value, ...]:
    """{ url = "...", aliases = [...] }: the URL, its path and each alias host."""
    if not isinstance(entry, Mapping):
        return ()
    url, aliases = entry.get("url"), entry.get("aliases")
    path = REGISTER_PATH.match(url).group("path") if isinstance(url, str) else ""
    return (
        ((Value("url", url, source, f"{location}.url"),) if isinstance(url, str) else ())
        + ((Value("path", path, source, f"{location}.url path"),) if path else ())
        + tuple(
            classified(alias, source, f"{location}.aliases[{index}]")
            for index, alias in listed(aliases)
            if isinstance(alias, str)
        )
    )


def register_values(node: Mapping[str, Any], source: str, location: str = "") -> tuple[Value, ...]:
    """Every url and alias of a topic, every host and IP range of a group, and of the tables below."""
    here = flatten(
        site_values(entry, source, f"{location}.urls[{index}]") for index, entry in listed(node.get("urls"))
    ) + tuple(
        classified(text, source, f"{location}.{key}[{index}]")
        for key in ("hosts", "ips")
        for index, text in listed(node.get(key))
        if isinstance(text, str)
    )
    below = flatten(
        register_values(child, source, f"{location}.{key}" if location else key)
        for key, child in node.items()
        if isinstance(child, Mapping)
    )
    return here + below


# --- Values from a rendered policy script (pure, given its text) --------------

REGISTER_PATH = re.compile(r"(?:[a-z][a-z0-9+.-]*://[^/?#]*)?(?P<path>[^?#]*)", re.I)
POLICY_ARRAYS = ("ALLOW_HOSTS", "DENY_HOSTS", "HTTP_RULES")
QUOTED = re.compile(r"'(?P<text>[^']*)'")
HTTP_DECISIONS = ("allow", "deny")
HTTP_METHOD = re.compile(r"[A-Z]+")


def array_lines(lines: Sequence[str], name: str) -> tuple[tuple[int, str], ...]:
    """(line number, stripped line) inside `NAME=( ... )`, comments and blank lines dropped."""
    numbered = enumerate((line.strip() for line in lines), start=1)
    from_start = tuple(dropwhile(lambda item: item[1] != f"{name}=(", numbered))
    body = takewhile(lambda item: item[1] != ")", from_start[1:])
    return tuple((number, line) for number, line in body if line and not line.startswith("#"))


def array_count_problems(lines: Sequence[str], name: str, source: str) -> Problems:
    """Each rule array must be defined exactly once."""
    count = sum(1 for line in lines if line.strip() == f"{name}=(")
    return () if count == 1 else (Problem(source, name, f"array must be defined exactly once (found {count})"),)


def http_rule_values(text: str, source: str, location: str) -> Parsed:
    """A "decision|host|METHOD|path" rule (empty path = all paths)."""
    fields = text.split("|")
    if len(fields) != 4:
        return Parsed((), (Problem(source, location, f"expected 'decision|host|METHOD|path': {text!r}"),))
    decision, host, method, path = fields
    problems = (
        (Problem(source, location, f"invalid decision {decision!r}"),) if decision not in HTTP_DECISIONS else ()
    ) + ((Problem(source, location, f"invalid method {method!r}"),) if not HTTP_METHOD.fullmatch(method) else ())
    values = (classified(host, source, f"{location} host"),) + (
        (Value("path", path, source, f"{location} path"),) if path else ()
    )
    return Parsed(values, problems)


def array_entry(name: str, source: str, number: int, line: str) -> Parsed:
    """One array line: a plain single-quoted value, nothing else."""
    location = f"{name} (line {number})"
    match = QUOTED.fullmatch(line)
    if match is None:
        return Parsed((), (Problem(source, location, f"not a plain single-quoted value: {line!r}"),))
    if name == "HTTP_RULES":
        return http_rule_values(match.group("text"), source, location)
    return Parsed((classified(match.group("text"), source, location),), ())


def policy_values(script: str, source: str) -> Parsed:
    """Every rule value of a rendered sbx-policy.sh."""
    lines = script.split("\n")
    return combine(
        chain(
            (Parsed((), array_count_problems(lines, name, source)) for name in POLICY_ARRAYS),
            (array_entry(name, source, number, line) for name in POLICY_ARRAYS for number, line in array_lines(lines, name)),
        )
    )


# --- Values from a rules file (pure, given its entries) --------------------------


def rule_entry_values(entry: str, source: str, number: int) -> Parsed:
    """One entry: "decision|host" (a host or IP range) or "decision|host|METHOD|path"."""
    location = f"entry {number}"
    fields = entry.split("|")
    if len(fields) == 4:
        return http_rule_values(entry, source, location)
    if len(fields) != 2:
        return Parsed((), (Problem(source, location, f"expected 'decision|host' or 'decision|host|METHOD|path': {entry!r}"),))
    decision, host = fields
    problems = (Problem(source, location, f"invalid decision {decision!r}"),) if decision not in HTTP_DECISIONS else ()
    return Parsed((classified(host, source, location),), problems)


def rules_values(data: str, source: str) -> Parsed:
    """Every value of a rules file: NUL-terminated entries, the last one terminated too."""
    entries = data.split("\0")
    if entries[-1]:
        return Parsed((), (Problem(source, "(file)", "last entry not NUL-terminated (truncated?)"),))
    return combine(rule_entry_values(entry, source, number) for number, entry in enumerate(entries[:-1], start=1))


# --- Input / output -----------------------------------------------------------


def unreadable(path: Path, error: Exception) -> Parsed:
    """An input that could not be read."""
    return Parsed((), (Problem(str(path), "(file)", f"cannot read: {error}"),))


def read_config(path: Path, values_of: Callable[[Mapping[str, Any], str], tuple[Value, ...]] = config_values) -> Parsed:
    """Values of one TOML file (a config by default, or a register)."""
    try:
        import tomllib  # pylint: disable=import-outside-toplevel  # Python 3.11+, only needed here
    except ModuleNotFoundError:
        return Parsed((), (Problem(str(path), "(file)", "Python 3.11+ is required to read TOML"),))
    try:
        return Parsed(values_of(tomllib.loads(path.read_text(encoding="utf-8")), str(path)), ())
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        return unreadable(path, error)


def read_policy(path: Path) -> Parsed:
    """Values of a rendered policy script."""
    try:
        return policy_values(path.read_text(encoding="utf-8"), str(path))
    except (OSError, UnicodeDecodeError) as error:
        return unreadable(path, error)


def read_rules(path: Path) -> Parsed:
    """Values of a rules file."""
    try:
        return rules_values(path.read_text(encoding="utf-8"), str(path))
    except (OSError, UnicodeDecodeError) as error:
        return unreadable(path, error)


def report(parsed: Parsed, what: str) -> int:
    """Print the result and return the exit code."""
    problems = parsed.problems + check_values(parsed.values)
    if problems:
        print(f"ERROR: unsafe network rules in {what}:", file=sys.stderr)
        print("\n".join(f"  - {problem}" for problem in problems), file=sys.stderr)
        return 1
    print(f"OK    network rules: {len(parsed.values)} values checked in {what}")
    return 0


USAGE = (
    "usage: check_network_rules.py config FILE.toml [FILE.toml ...] | register FILE.toml [FILE.toml ...]"
    " | policy SBX_POLICY_SH | rules RULES_FILE"
)


def main(argv: Sequence[str]) -> int:
    """Dispatch the command and return the exit code."""
    command, *arguments = argv[1:] or ("",)
    if command == "config" and arguments:
        return report(combine(read_config(Path(argument)) for argument in arguments), ", ".join(arguments))
    if command == "register" and arguments:
        parsed = combine(read_config(Path(argument), register_values) for argument in arguments)
        return report(parsed, ", ".join(arguments))
    if command == "policy" and len(arguments) == 1:
        return report(read_policy(Path(arguments[0])), arguments[0])
    if command == "rules" and len(arguments) == 1:
        return report(read_rules(Path(arguments[0])), arguments[0])
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
