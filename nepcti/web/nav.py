"""The six screens, and which panel sits on which.

`DESIGN.md` says six screens and no more. Seventeen shipped, three of them the
same queue and two the same outputs, which is MASTER-PLAN.md D3. The mapping
below is MASTER-PLAN.md section 3.2 held as data rather than as markup, so the
navigation and a later merge of two panels into one page cannot disagree about
where a panel belongs.

Overview came back on 8 December 2026: without it nobody could tell what had
been found or whether collection was working. It shows findings and the
lifecycle, not traffic counts, so it still does not read like a SIEM.
"""

from __future__ import annotations

SCREENS: tuple[dict, ...] = (
    {
        "key": "overview",
        "label": "Overview",
        "endpoint": "home",
        "panels": (
            ("home", "What is happening"),
            ("feedback_page", "Is it working"),
            ("posture_page", "Our mail exposure"),
            ("learning_page", "What our network reaches"),
        ),
    },
    {
        "key": "decide",
        "label": "Review",
        "endpoint": "review_queue",
        "panels": (
            ("review_queue", "Review"),
        ),
    },
    {
        "key": "requirements",
        "label": "Questions",
        "endpoint": "requirements_page",
        "panels": (
            ("requirements_page", "What we watch for"),
            ("check", "Check a name"),
        ),
    },
    {
        "key": "outputs",
        "label": "Share",
        "endpoint": "outputs_page",
        "panels": (
            ("outputs_page", "Files for other systems"),
        ),
    },
    {
        "key": "setup",
        "label": "Setup",
        "endpoint": "brands_page",
        "panels": (
            ("brands_page", "Institutions"),
            ("trust_list", "Trusted names"),
            ("policy_page", "Policy"),
            ("tokens_page", "API tokens"),
        ),
    },
    {
        "key": "log",
        "label": "Log",
        "endpoint": "audit_log",
        "panels": (),
    },
)

# Reached by clicking rather than from the navigation, with the screen it sits
# under so a reader still sees where they are.
BELONGS_TO = {
    "observation_page": "decide",
    "brand_page": "setup",
    # The two other states of the one decision screen. They keep their own
    # paths because a URL is bookmarked, so the navigation still has to know
    # which screen a reader is on when they arrive by one of them.
    "decision_queue": "decide",
    "indicators_page": "decide",
    "integrations_page": "outputs",
}

# A screen's own landing endpoint counts as belonging to it even when it has
# no panels, or the Log tab would never be marked as current.
_BY_ENDPOINT = {screen["endpoint"]: screen["key"] for screen in SCREENS}
_BY_ENDPOINT.update({
    endpoint: screen["key"]
    for screen in SCREENS
    for endpoint, _ in screen["panels"]
})
_BY_ENDPOINT.update(BELONGS_TO)
_BY_KEY = {screen["key"]: screen for screen in SCREENS}


def screen_for(endpoint: str | None) -> str:
    """The screen key an endpoint sits under, or "" for login and errors."""
    return _BY_ENDPOINT.get(endpoint or "", "")


def panels_for(endpoint: str | None) -> tuple[tuple[str, str], ...]:
    """The sibling panels of the screen this endpoint sits on."""
    screen = _BY_KEY.get(screen_for(endpoint))
    return tuple(screen["panels"]) if screen else ()
