"""The console's stylesheet, checked against the markup that uses it.

Nav and routing are covered by the front-door checks in `verify.sh`; this file
is only about whether what the templates ask for actually exists.
"""
def test_every_class_the_templates_use_is_defined():
    """The stylesheet pass of 1 December 2026, kept as a test.

    Two classes were used across five screens and defined nowhere, so
    explanatory prose and the queue's filter row rendered as ordinary
    paragraphs. A missing rule is invisible in review and obvious to the
    person using the console, which is the wrong way round.

    Dynamic attributes are skipped on purpose: `class="state state-{{ x }}"`
    cannot be resolved without rendering, and an earlier version of this audit
    reported fourteen false positives by treating them as absent.
    """
    import re
    from pathlib import Path

    web = Path(__file__).resolve().parent.parent / "nepcti" / "web"
    css = (web / "static" / "console.css").read_text(encoding="utf-8")
    defined = set(re.findall(r"\.([A-Za-z][\w-]*)", css))

    used = {}
    for page in sorted((web / "templates").glob("*.html")):
        text = page.read_text(encoding="utf-8")
        for match in re.finditer(r'class="([^"{}]+)"', text):
            for name in match.group(1).split():
                used.setdefault(name, set()).add(page.name)

    missing = {name: sorted(pages) for name, pages in used.items()
               if name not in defined}
    assert missing == {}, missing
