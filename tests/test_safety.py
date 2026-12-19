import pytest

from nepcti import safety

# Each of these is something an attacker could try to push into a zone file,
# a syslog line, a filename or the terminal. None may pass validation.
HOSTILE = [
    "evil.com\nzone-directive",
    "evil.com\r\nmore",
    "evil.com;rm -rf /",
    "evil.com$(id)",
    "evil.com`id`",
    "evil .com",
    "evil.com\x00",
    "evil.com\x1b[31m",
    "../../etc/passwd",
    "..\\windows\\system32",
    "/etc/passwd",
    "evil.com/../other",
    "<script>alert(1)</script>.com",
    "evil.com|pipe",
    'evil.com"quote',
    "evil.com'quote",
    "EVIL.COM",
    "evil..com",
    ".evil.com",
    "evil.com.",
    "-evil.com",
    "evil-.com",
    "evil",
    "",
    "a" * 254 + ".com",
    "a" * 64 + ".com",
    None,
    12345,
]


@pytest.mark.parametrize("value", HOSTILE)
def test_hostile_values_are_rejected(value):
    assert safety.is_valid_hostname(value) is False


VALID = [
    "nabilbank.com",
    "nepalbank.com.np",
    "laxmisunrise-nid-sample.vercel.app",
    "xn--nbilbank-16g.com",
    "a.co",
    "nsbl.statebank",
]


@pytest.mark.parametrize("value", VALID)
def test_real_hostnames_pass(value):
    assert safety.is_valid_hostname(value) is True


def test_require_hostname_raises_and_does_not_leak_raw_text():
    with pytest.raises(safety.UnsafeValue) as error:
        safety.require_hostname("evil.com\ninjected")
    assert "\n" not in str(error.value)


def test_strip_control_removes_escapes_and_newlines():
    cleaned = safety.strip_control("host\x1b[31m\nname\x00")
    assert "\x1b" not in cleaned
    assert "\n" not in cleaned
    assert "\x00" not in cleaned


def test_escape_cef_neutralises_separators():
    escaped = safety.escape_cef("a=b\\c\nd")
    assert "\\=" in escaped
    assert "\\\\" in escaped
    assert "\n" not in escaped


def test_truncate_input_bounds_size():
    assert len(safety.truncate_input("x" * 99999)) == safety.MAX_INPUT_LEN


def test_safe_filename_part_cannot_traverse():
    cleaned = safety.safe_filename_part("../../etc/passwd")
    assert "/" not in cleaned
    assert not cleaned.startswith(".")
    for value in ("..", "///", "", "\x00"):
        with pytest.raises(safety.UnsafeValue):
            safety.safe_filename_part(value)


def test_analyze_bounds_huge_input():
    from nepcti import normalize
    result = normalize.analyze("a" * 50000 + ".com")
    assert len(result.raw) == safety.MAX_INPUT_LEN
    assert "INPUT_TRUNCATED" in result.codes()


def test_ingest_rejects_hostile_hostnames_before_storage():
    from nepcti import ingest
    rejected = []
    for value in ("evil.com\ninjected", "../../etc/passwd", "EVIL.COM\x00", ""):
        assert ingest._accept_host(value, "test", rejected) is None
    assert len(rejected) == 4
    assert all("\n" not in entry[1] for entry in rejected)


def test_ingest_accepts_and_canonicalises_a_real_hostname():
    from nepcti import ingest
    rejected = []
    assert ingest._accept_host("NabilBank.com", "test", rejected) == "nabilbank.com"
    assert rejected == []


def test_direction_override_characters_are_neutralised_in_output():
    """A tool that reports the filename trick must not reproduce it.

    "invoice<U+202E>fdp.exe" renders as "invoiceexe.pdf" in a bidi-aware
    terminal or browser, so printing it raw would deceive the analyst with the
    very string being flagged.
    """
    name = "invoice" + chr(0x202E) + "fdp.exe"
    cleaned = safety.strip_control(name)
    assert chr(0x202E) not in cleaned
    assert cleaned.endswith(".exe")
    for codepoint in (0x202A, 0x202B, 0x202D, 0x2066, 0x2069, 0x200F, 0x061C):
        assert chr(codepoint) not in safety.strip_control(chr(codepoint) + "x")


def test_an_ordinary_name_is_untouched():
    assert safety.strip_control("laxmisunrise-nid-sample.vercel.app") == \
        "laxmisunrise-nid-sample.vercel.app"


def test_remove_control_deletes_where_strip_control_marks():
    """Two functions on purpose: a parser wants the character gone, a reader
    wants to see that something was taken out."""
    name = "ex" + chr(0x202E) + "e"
    assert safety.strip_control(name) == "ex?e"
    assert safety.remove_control(name) == "exe"
    for codepoint in (0x00, 0x09, 0x0A, 0x0D, 0x1B, 0x202E, 0x200F):
        assert safety.remove_control("a" + chr(codepoint) + "b") == "ab"


def test_collapse_whitespace_unfolds_a_header():
    """Order matters: collapse first, then delete.

    The other way round deletes the folding whitespace outright and glues the
    tokens either side of a fold together, losing the boundary the parser
    needs.
    """
    folded = "mx.example;\r\n\tspf=fail;\r\n\tdkim=none"
    assert safety.remove_control(safety.collapse_whitespace(folded)) == \
        "mx.example; spf=fail; dkim=none"
    assert safety.collapse_whitespace(safety.remove_control(folded)) == \
        "mx.example;spf=fail;dkim=none"
    assert safety.collapse_whitespace("  a   b \t c  ") == "a b c"
    assert safety.collapse_whitespace("") == ""
    assert safety.collapse_whitespace(None) == ""


def test_no_two_schemas_define_the_same_table():
    """Two table names collided silently and broke working code twice.

    CREATE TABLE IF NOT EXISTS means the first definition wins and the second is
    ignored, so a new table taking an existing name leaves every writer of the
    old one failing at runtime with a missing column. The test suite did not
    catch either case; verify.sh did, both times.
    """
    import re

    from nepcti import observe, posture, store
    from nepcti.web import api, security

    pattern = re.compile(r"CREATE TABLE IF NOT EXISTS (\w+)")
    owners = {}
    clashes = []
    for module in (store, observe, posture, api, security):
        schema = getattr(module, "SCHEMA", "")
        seen_here = set()
        for table in pattern.findall(schema):
            if table in seen_here:
                clashes.append(f"{table}: defined twice in {module.__name__}")
            seen_here.add(table)
            if table in owners and owners[table] != module.__name__:
                clashes.append(f"{table}: {owners[table]} and {module.__name__}")
            owners[table] = module.__name__
    assert clashes == [], clashes
