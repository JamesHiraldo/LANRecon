from pathlib import Path

from lanrecon_pro import __version__


def test_windows_launcher_matches_package_version_and_preserves_nmap_consent():
    launcher = (Path(__file__).parents[1] / "lanrecon.bat").read_text(encoding="utf-8")
    assert f"LANRECON_VERSION={__version__}" in launcher
    assert "--os-detect --trace-routes --share-enum" in launcher
    assert "--use-nmap" not in launcher
    assert "LANRecon will ask for Nmap permission" in launcher
    assert "--sniff-only --live-dashboard --graph" in launcher
    assert "--list-interfaces" in launcher
    assert "--authorized-arp-assessment --arp-dry-run" in launcher
    assert "--authorized-arp-assessment" in launcher
    assert "--arp-restore-only" in launcher
    assert "I HAVE EXPLICIT AUTHORIZATION" not in launcher
    assert '-m lanrecon_pro --output-dir "%LANRECON_ROOT%reports" %*' in launcher


def test_windows_launcher_checks_runtime_health_before_selection():
    launcher = (Path(__file__).parents[1] / "lanrecon.bat").read_text(encoding="utf-8")
    assert "sys.version_info" in launcher
    assert "where py" in launcher
    assert "where python" in launcher
    assert "color 0B" in launcher
    assert "color 0C" in launcher
