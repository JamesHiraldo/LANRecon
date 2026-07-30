from lanrecon_pro.cli import PLATFORM_STYLES, SEVERITY_STYLES, _severity_text


def test_console_theme_has_distinct_risk_and_platform_colors():
    assert len(set(SEVERITY_STYLES.values())) == len(SEVERITY_STYLES)
    assert SEVERITY_STYLES["critical"] != SEVERITY_STYLES["info"]
    assert PLATFORM_STYLES["windows"] != PLATFORM_STYLES["linux"]
    assert PLATFORM_STYLES["macOS"] != PLATFORM_STYLES["smart/embedded"]
    assert _severity_text("critical").plain == "CRITICAL"
