"""Download selected IoT-23 conn.log.labeled scenarios from Stratosphere Laboratory."""

from pathlib import Path
import urllib.request

BASE_URL = "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios"
SCENARIOS = [
    "CTU-IoT-Malware-Capture-34-1",
    "CTU-IoT-Malware-Capture-1-1",
    "CTU-IoT-Malware-Capture-48-1",
]


def download_scenarios(raw_dir: Path) -> None:
    raw_dir.mkdir(parents=True, exist_ok=True)
    for scenario in SCENARIOS:
        target = raw_dir / scenario / "conn.log.labeled"
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and target.stat().st_size > 0:
            print(f"[SKIP] {scenario} already exists ({target.stat().st_size:,} bytes)")
            continue
        url = f"{BASE_URL}/{scenario}/bro/conn.log.labeled"
        print(f"[GET]  {url} -> {target}")
        urllib.request.urlretrieve(url, target)
        print(f"[OK]   {scenario} ({target.stat().st_size:,} bytes)")


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    download_scenarios(root / "data" / "raw")
