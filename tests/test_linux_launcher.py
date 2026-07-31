import re
from pathlib import Path

from lanrecon_pro import __version__


def test_linux_launcher_matches_package_version_and_preserves_nmap_consent():
    launcher = (Path(__file__).parents[1] / "lanrecon.sh").read_text(encoding="utf-8")
    version = re.search(r'^LANRECON_VERSION="([^"]+)"', launcher, re.MULTILINE)
    assert version and version.group(1) == __version__
    assert "#!/usr/bin/env bash" in launcher
    assert "python3" in launcher
    assert "--auto --scope endpoint --no-nmap" in launcher
    assert "--auto --scope subnet --no-nmap --graph" in launcher
    assert "--authorized-arp-assessment --arp-dry-run" in launcher
    assert "--arp-tool-provider dsniff-linux" not in launcher
    assert "--use-nmap" not in launcher


def test_linux_launcher_forwards_arguments_without_shell_reassembly():
    launcher = (Path(__file__).parents[1] / "lanrecon.sh").read_text(encoding="utf-8")
    assert (
        '"${LANRECON_PYTHON}" -m lanrecon_pro '
        '--output-dir "${LANRECON_ROOT}/reports" "$@"'
    ) in launcher
    assert "eval " not in launcher
