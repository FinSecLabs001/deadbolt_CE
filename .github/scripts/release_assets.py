#!/usr/bin/env python3
"""Create normalized release archives and a complete checksum manifest."""

import argparse
import datetime
import gzip
import hashlib
import re
import shutil
import tarfile
import zipfile
from pathlib import Path

MANIFEST = "SHA256SUMS.txt"
PROVENANCE_SUFFIXES = (".sig", ".pem", ".sigstore.json")
SAFE_NAME = re.compile(r"[A-Za-z0-9._+-]+")


def files_in(directory: Path) -> list[Path]:
    files = []
    for path in directory.iterdir():
        if path.name == MANIFEST or path.name.endswith(PROVENANCE_SUFFIXES):
            continue
        if path.is_symlink() or not path.is_file() or not SAFE_NAME.fullmatch(path.name):
            raise ValueError(f"unsupported release entry: {path.name!r}")
        files.append(path)
    if not files:
        raise ValueError("no release artifacts found")
    return sorted(files, key=lambda path: path.name)


def checksum(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def manifest_bytes(directory: Path) -> bytes:
    return "".join(f"{checksum(path)}  {path.name}\n" for path in files_in(directory)).encode(
        "ascii"
    )


def write_checksums(directory: Path) -> None:
    for path in directory.iterdir():
        if path.name.endswith(PROVENANCE_SUFFIXES):
            raise ValueError(f"unexpected existing provenance file: {path.name!r}")
    manifest = directory / MANIFEST
    if manifest.is_symlink():
        raise ValueError("checksum manifest must not be a symbolic link")
    manifest.write_bytes(manifest_bytes(directory))


def verify_checksums(directory: Path) -> None:
    if (directory / MANIFEST).read_bytes() != manifest_bytes(directory):
        raise ValueError("release checksum manifest does not match the artifacts")


def archive(package: Path, destination: Path, epoch: int) -> None:
    if epoch < 0 or epoch > 0xFFFFFFFF:
        raise ValueError("SOURCE_DATE_EPOCH must fit in an unsigned 32-bit timestamp")
    files = files_in(package)
    if destination.name.endswith(".zip"):
        stamp = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
        stamp = min(
            max(stamp, datetime.datetime(1980, 1, 1, tzinfo=datetime.timezone.utc)),
            datetime.datetime(2107, 12, 31, 23, 59, 58, tzinfo=datetime.timezone.utc),
        )
        with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as output:
            for path in files:
                info = zipfile.ZipInfo(path.name, stamp.timetuple()[:6])
                info.create_system = 3
                info.external_attr = (0o644 if path.name in ("LICENSE", "NOTICE") else 0o755) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                with path.open("rb") as source, output.open(info, "w") as target:
                    shutil.copyfileobj(source, target)
    elif destination.name.endswith(".tar.gz"):
        with destination.open("wb") as target:
            with gzip.GzipFile(filename="", mode="wb", fileobj=target, mtime=epoch) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as output:
                    for path in files:
                        info = tarfile.TarInfo(path.name)
                        info.size = path.stat().st_size
                        info.mode = 0o644 if path.name in ("LICENSE", "NOTICE") else 0o755
                        info.mtime = epoch
                        info.uid = info.gid = 0
                        info.uname = info.gname = ""
                        with path.open("rb") as source:
                            output.addfile(info, source)
    else:
        raise ValueError("archive destination must end in .zip or .tar.gz")


def main() -> None:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    make_archive = commands.add_parser("archive")
    make_archive.add_argument("package", type=Path)
    make_archive.add_argument("destination", type=Path)
    make_archive.add_argument("epoch", type=int)
    for command in ("checksums", "verify"):
        commands.add_parser(command).add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "archive":
        archive(args.package, args.destination, args.epoch)
    elif args.command == "checksums":
        write_checksums(args.directory)
    else:
        verify_checksums(args.directory)


if __name__ == "__main__":
    main()
