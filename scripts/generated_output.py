"""Replace only named generated trees, after a successful build in staging."""
from pathlib import Path
import shutil


def validate_output(output: Path, source_root: Path) -> Path:
    output = output.absolute()
    resolved = output.resolve()
    source_root = source_root.resolve()
    if resolved == source_root or source_root.is_relative_to(resolved):
        raise ValueError("Output must not be the source repository or its parent")
    if output.is_symlink() or output.is_junction() or resolved != output:
        raise ValueError("Output must not traverse symlinks or junctions")
    return resolved


def publish_generated(staging: Path, output: Path, trees: tuple[str, ...], marker: str) -> None:
    # Validate every destination before touching any files. Never recursively
    # delete the output root, Git history or unrelated files alongside it.
    destinations = []
    for name in trees:
        target = output / name
        if target.is_symlink() or target.is_junction() or target.resolve() != target or not target.resolve().is_relative_to(output):
            raise ValueError(f"Unsafe generated directory: {target}")
        if target.exists():
            if not target.is_dir():
                raise ValueError(f"Generated directory is a file: {target}")
            if any(target.iterdir()) and not (output / marker).is_file():
                raise ValueError(f"Refusing to replace unrecognized output: {target}")
        destinations.append((staging / name, target))
    # Root-level files may be replaced, but not symlink destinations.
    files = [file for file in staging.iterdir() if file.is_file()]
    for file in files:
        target = output / file.name
        if target.is_symlink() or target.is_junction() or target.resolve() != target:
            raise ValueError(f"Unsafe generated file: {target}")
    output.mkdir(parents=True, exist_ok=True)
    for source, target in destinations:
        if target.exists():
            shutil.rmtree(target)
        if source.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(source), str(target))
    for file in files:
        shutil.copyfile(file, output / file.name)
