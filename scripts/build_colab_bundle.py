"""Package what the walkthrough notebook needs, for Google Colab or any other machine.

    python -m scripts.build_colab_bundle   ->  colab_bundle.zip  (about 10 MB)

The notebook imports `src/` and `scripts/` rather than carrying its own copy of the
pipeline, so it needs the project around it. On Colab it clones the repo to get it;
this bundle is the offline alternative for a machine that cannot reach GitHub, and
it also saves the corpus download. It holds exactly what the notebook needs: the code, the
figures it displays, the raw corpora so Colab need not download 17 MB, and the pinned
requirements. It deliberately leaves out git history, the brain, tests and the built PDF.

**Rebuild it after changing any code.** An old bundle is a fork of the project that runs
quietly out of date — the same drift the figure audits exist to prevent.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "colab_bundle.zip"
TOP = "IT113_FINAL_PROJECT"

DIRECTORIES = ("src", "scripts", "notebooks", "reports", "data/raw")
FILES = ("requirements.txt",)
SKIP = {"__pycache__", ".ipynb_checkpoints"}


def main() -> None:
    missing = [d for d in DIRECTORIES if not (ROOT / d).is_dir()]
    if missing:
        raise SystemExit(
            f"Cannot bundle: {', '.join(missing)} not found. "
            "Run `python -m src.corpus` first if data/raw is the missing one."
        )

    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in FILES:
            archive.write(ROOT / name, f"{TOP}/{name}")
        for directory in DIRECTORIES:
            for path in sorted((ROOT / directory).rglob("*")):
                if path.is_file() and not any(part in SKIP for part in path.parts):
                    archive.write(path, f"{TOP}/{path.relative_to(ROOT).as_posix()}")

    with zipfile.ZipFile(OUT) as archive:
        names = archive.namelist()

    # Self-check: a bundle missing the corpus or the notebook fails only once it is in
    # Colab, which is the worst place to find out.
    assert any(n.endswith(".ipynb") for n in names), "the notebook is missing"
    assert sum(1 for n in names if "/data/raw/" in n) >= 3, "the corpora are missing"
    assert any(n.endswith("src/model.py") for n in names), "src/ is missing"
    size_mb = OUT.stat().st_size / 1024 / 1024
    assert size_mb > 5, f"bundle is only {size_mb:.1f} MB; the corpora are probably absent"

    print(f"wrote {OUT.name}  ({size_mb:.1f} MB, {len(names)} files)")
    print("The notebook clones the repo on Colab, so this is only needed where that")
    print("cannot reach GitHub: upload it next to the notebook and it is used instead.")


if __name__ == "__main__":
    main()
