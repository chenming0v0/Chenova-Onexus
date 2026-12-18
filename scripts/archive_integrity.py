# SPDX-License-Identifier: AGPL-3.0-only
"""逐成员核对发布归档的完整内部清单及独立资产字节。"""
import hashlib
from pathlib import PurePosixPath
import tarfile
import zipfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def members(path):
    files = {}
    def add(name, data):
        normalized = PurePosixPath(name)
        assert not normalized.is_absolute() and ".." not in normalized.parts and "\\" not in name, name
        name = normalized.as_posix()
        assert name not in files, f"重复归档成员: {name}"
        files[name] = data
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                if not item.is_dir():
                    add(item.filename, archive.read(item))
    else:
        with tarfile.open(path) as archive:
            for item in archive.getmembers():
                assert item.isdir() or item.isfile(), f"不支持的归档成员: {item.name}"
                if item.isfile():
                    add(item.name, archive.extractfile(item).read())
    return files


def verify_package(path, prefix="", same_files=None):
    files = members(path)
    assert all(name.startswith(prefix) for name in files), "清单根不能隐藏其他文件"
    files = {name[len(prefix):]: data for name, data in files.items()}
    manifest = files.pop("SHA256SUMS").decode("utf-8")
    expected = {}
    for line in manifest.splitlines():
        sha, name = line.split("  ", 1)
        assert name not in expected
        expected[name] = sha
    assert expected == {name: digest(data) for name, data in files.items()}, "内部清单与完整归档内容不符"
    for name, source in (same_files or {}).items():
        assert files[name] == source.read_bytes(), f"独立资产字节不符: {name}"
    return len(files)


def verify_sums(directory):
    expected = {}
    for line in (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        sha, name = line.split("  ", 1)
        assert name not in expected
        expected[name] = sha
    actual = {p.relative_to(directory).as_posix(): digest(p.read_bytes())
              for p in directory.rglob("*") if p.is_file() and p != directory / "SHA256SUMS"}
    assert actual == expected, "发布资产清单不完整或字节不符"
