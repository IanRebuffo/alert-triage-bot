"""Empaqueta el codigo y sus dependencias en build/lambda.zip para AWS Lambda.

Las dependencias se descargan para Linux x86_64 / Python 3.12 (el sistema
donde corre Lambda), aunque el script se ejecute en Windows o macOS.

Uso:
    python scripts/build_lambda.py
"""

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
PACKAGE_DIR = BUILD_DIR / "package"
ZIP_BASE = BUILD_DIR / "lambda"


def main() -> None:
    shutil.rmtree(PACKAGE_DIR, ignore_errors=True)
    PACKAGE_DIR.mkdir(parents=True)

    subprocess.run(
        [
            sys.executable, "-m", "pip", "install",
            "--requirement", str(ROOT / "requirements.txt"),
            "--target", str(PACKAGE_DIR),
            "--platform", "manylinux2014_x86_64",
            "--implementation", "cp",
            "--python-version", "3.12",
            "--only-binary=:all:",
            "--quiet",
        ],
        check=True,
    )
    shutil.copytree(
        ROOT / "triage",
        PACKAGE_DIR / "triage",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )

    archive = shutil.make_archive(str(ZIP_BASE), "zip", PACKAGE_DIR)
    size_kb = Path(archive).stat().st_size // 1024
    print(f"Paquete listo: {Path(archive).relative_to(ROOT)} ({size_kb} KB)")


if __name__ == "__main__":
    main()
