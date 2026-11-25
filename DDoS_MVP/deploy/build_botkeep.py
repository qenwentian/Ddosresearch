"""Build the public website ZIP from the shared templates and logging code."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parent.parent
archive_path = ROOT / "deploy" / "traffic-lab-botkeep.zip"
with ZipFile(archive_path, "w", compression=ZIP_DEFLATED) as archive:
    archive.write(ROOT / "deploy" / "botkeep_demo.py", "app.py")
    archive.write(ROOT / "server" / "traffic_log.py", "traffic_log.py")
    for name in ("index.html", "logs.html"):
        archive.write(ROOT / "server" / "templates" / name, f"templates/{name}")
    archive.writestr("requirements.txt", "Flask>=3.1,<4\ngunicorn>=23,<26\n")
print(archive_path)
