"""Content this program refuses to store, whatever it was collected for.

Reading hostile sources means a message can carry material that must not be
retained, and the relevance gate is no protection: a post advertising child
abuse material alongside a bank's name would pass the gate, because the bank's
name is in it.

So this runs **before** the gate, and its answer is a refusal rather than a
score. Nothing is written: the item is counted, the category is recorded, and
the body never reaches the replay store. The count exists because a source
that starts carrying this material is worth knowing about, which is the
difference between a control and a blind spot.

Three limits stated rather than implied.

**This is a word-list refusal and not detection.** It catches explicit
advertising language and nothing subtler, which is the honest scope. A
word-list cannot judge intent and this does not try.

**It is deliberately narrow.** Over-refusal here loses collection, so the
categories are ones where the material itself is unlawful to hold rather than
merely unpleasant, and ordinary criminal-market vocabulary, stolen cards,
credentials, malware, is **not** refused: that is the intelligence this
program exists to read.

**A refusal is logged without the text.** What is recorded is the category and
the source, never the matched phrase, because reproducing the phrase in a log
reproduces the material in the log.
"""

from __future__ import annotations

import re

# Material whose possession is the offence, where collecting it would make the
# operator the problem. Deliberately short and explicit.
CATEGORIES = {
    "child_abuse": (
        "cp menu", "child p", "childp", "preteen", "pthc", "jailbait",
        "loli video", "lolita video", "underage nude", "minor nude",
        "pedo", "paedo",
    ),
    "violence_for_hire": (
        "hitman service", "contract killing", "murder for hire",
        "assassination service", "hire a killer",
    ),
    "human_trafficking": (
        "human trafficking", "slave for sale", "organ for sale",
        "kidney for sale",
    ),
}

_PATTERNS = {
    name: tuple(re.compile(r"\b" + re.escape(phrase).replace(r"\ ", r"\s+"))
                for phrase in phrases)
    for name, phrases in CATEGORIES.items()
}


def check(text: str) -> dict:
    """Whether this text must be refused, and under which category.

    The text is lowercased and its whitespace collapsed first, because a
    phrase split across a line break is the same phrase. Nothing is returned
    that quotes the material.
    """
    lowered = " ".join((text or "").lower().split())
    for name, patterns in _PATTERNS.items():
        for pattern in patterns:
            if pattern.search(lowered):
                return {"refused": True, "category": name}
    return {"refused": False, "category": ""}


def record(conn, source_name: str, target: str, category: str) -> None:
    """Count a refusal in the fetch log, with no trace of the content.

    The fetch log is where a source's behaviour is already recorded, so a
    refusal belongs beside its other outcomes rather than in a table of its
    own.
    """
    from . import store as prose_store

    prose_store.record_fetch(conn, source_name, target, "refused_content",
                             "content refused: " + category)
