"""Check an isolated Hatchling build against the source manifest, without extracting it."""

import argparse
import configparser
import stat
import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from importlib.metadata import distributions
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from nervstack import __version__

ROOT = Path(__file__).resolve().parents[1]
NAME = f"nervstack-{__version__}"
INFO = f"{NAME}.dist-info"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_environment():
    """Catch unpinned transitive dependencies as well as missing release tools."""
    pins = set()
    for line in (ROOT / "constraints/linux.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            item = Requirement(line)
            if not item.marker or item.marker.evaluate():
                pins.add((canonicalize_name(item.name), str(item.specifier)))
    installed = {(canonicalize_name(d.name), f"=={d.version}") for d in distributions()}
    expected = pins | {("nervstack", f"=={__version__}")}
    require(
        installed == expected, f"Unexpected or missing versions: {sorted(installed ^ expected)}"
    )


def metadata(raw):
    data = BytesParser().parsebytes(raw)
    require(data["Name"] == "nervstack" and data["Version"] == __version__, "Wrong identity")
    require(data["Requires-Python"] == ">=3.11", "Wrong Python floor")
    require(data["License-Expression"] == "Apache-2.0", "Wrong license")
    require(set(data.get_all("License-File", [])) == {"LICENSE", "NOTICE"}, "License files")
    return sorted(data.get_all("Requires-Dist", []))


def verify(out):
    wheel = out / f"{NAME}-py3-none-any.whl"
    source = out / f"{NAME}.tar.gz"
    require(set(out.iterdir()) == {wheel, source}, "Expected only one sdist and one wheel")
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["hatch"]["build"]
    application = set(config["only-include"])
    extras = set(config["targets"]["sdist"]["force-include"])
    files = (
        application | extras | {".gitignore", "LICENSE", "NOTICE", "pyproject.toml", "README.md"}
    )
    with tarfile.open(source) as archive:
        paths = {f"{NAME}/{f}" for f in files | {"PKG-INFO"}}
        require(sorted(archive.getnames()) == sorted(paths), "Unexpected sdist contents")
        for member in archive:
            require(member.isfile(), "Only regular files are allowed in the sdist")
            raw = archive.extractfile(member).read()
            path = member.name.removeprefix(f"{NAME}/")
            if path == "PKG-INFO":
                dependencies = metadata(raw)
            else:
                require(raw == (ROOT / path).read_bytes(), "Changed sdist member")
    with zipfile.ZipFile(wheel) as archive:
        runtime = {name.removeprefix("src/"): name for name in application}
        runtime.update({f"{INFO}/licenses/{f}": f for f in ("LICENSE", "NOTICE")})
        generated = {f"{INFO}/{f}" for f in ("METADATA", "RECORD", "WHEEL", "entry_points.txt")}
        require(sorted(archive.namelist()) == sorted(runtime.keys() | generated), "Wheel contents")
        for member in archive.infolist():
            require(not stat.S_ISLNK(member.external_attr >> 16), "Wheel contains links")
        for name, original in runtime.items():
            require(archive.read(name) == (ROOT / original).read_bytes(), "Changed wheel member")
        require(metadata(archive.read(f"{INFO}/METADATA")) == dependencies, "Dependency mismatch")
        entry = configparser.ConfigParser()
        entry.read_string(archive.read(f"{INFO}/entry_points.txt").decode())
        require(dict(entry["console_scripts"]) == {"nervstack": "nervstack.cli:app"}, "Entry point")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--check-environment", action="store_true")
    args = parser.parse_args()
    if args.check_environment:
        check_environment()
    verify(args.directory)
    print(f"Verified {NAME} sdist and wheel")
