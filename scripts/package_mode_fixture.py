# SPDX-License-Identifier: AGPL-3.0-only
"""纯文件回归 fixture：验证 Linux 发布二进制 mode 与 SHA256 清单。"""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile


def check(ensure_linux_executable, verify_linux_archive_modes, verify_package):
    if os.name != "posix":
        return {"status": "skipped", "reason": "Unix mode 需在 POSIX runner 验证"}

    with tempfile.TemporaryDirectory(prefix="onexus-package-mode-") as temp:
        root = Path(temp)
        source_dir = root / "source"
        stage = root / "stage"
        source_dir.mkdir()
        stage.mkdir()
        contents = {
            "onexus-server": b"fixture-server-binary-content\n",
            "onexus-setup": b"fixture-setup-binary-content\n",
        }
        for name, data in contents.items():
            source = source_dir / name
            source.write_bytes(data)
            source.chmod(0o644)
            shutil.copy2(source, stage / name)
            ensure_linux_executable(stage / name)

        sums = "".join(
            f"{hashlib.sha256(data).hexdigest()}  {name}\n"
            for name, data in sorted(contents.items())
        )
        (stage / "SHA256SUMS").write_text(sums, encoding="utf-8", newline="\n")
        archive_path = root / "fixture.tar.gz"
        with tarfile.open(archive_path, "w:gz") as archive:
            archive.add(stage, arcname="fixture")

        modes = verify_linux_archive_modes(archive_path)
        verified_members = verify_package(archive_path, prefix="fixture/")
        assert verified_members == len(contents), verified_members
        assert all(mode & 0o111 for mode in modes.values()), modes

        broken_archive = root / "fixture-without-execute.tar.gz"
        with tarfile.open(broken_archive, "w:gz") as archive:
            def strip_server_execute(member):
                if Path(member.name).name == "onexus-server":
                    member.mode &= ~0o111
                return member

            archive.add(stage, arcname="fixture", filter=strip_server_execute)
        try:
            verify_linux_archive_modes(broken_archive)
        except AssertionError as error:
            assert "onexus-server" in str(error), str(error)
        else:
            raise AssertionError("缺少服务执行位的归档未被拒绝")

        return {
            "status": "passed",
            "members": verified_members,
            "modes": {name: f"{mode:#06o}" for name, mode in modes.items()},
            "sha256_manifest": "passed",
            "missing_execute_bit": "rejected",
        }


if __name__ == "__main__":
    from verify_server import ensure_linux_executable, verify_linux_archive_modes
    from archive_integrity import verify_package

    print(check(ensure_linux_executable, verify_linux_archive_modes, verify_package))
