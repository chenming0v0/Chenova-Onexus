# SPDX-License-Identifier: AGPL-3.0-only
"""GitHub托管Linux：真实PTY向导、密码不回显、初始化重试与可搬迁CF配置。"""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid
import pexpect
from harness import port


def command(*args, success=True):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=60)
    assert (result.returncode == 0) == success, "部署命令状态错误（凭据不输出）"
    return result


def terminal(binary):
    child = pexpect.spawn(str(binary), encoding="utf-8", timeout=60, dimensions=(80, 200), echo=False)
    transcript = io.StringIO()
    child.logfile_read = transcript
    return child, transcript


def answer(child, prompt, text=""):
    child.expect_exact(prompt)
    child.sendline(text)


def choose(child, prompt, index=0):
    child.expect_exact(prompt)
    for _ in range(index):
        child.send("\x1b[B")
    child.sendline()


def finish(child):
    child.expect(pexpect.EOF)
    child.close()
    assert child.exitstatus == 0, "向导未完成"


def check(binary, root, temp):
    data = temp / "retry"
    origin = f"https://127.0.0.1:{port()}"
    args = [binary, "init", "--data-dir", data, "--url", origin, "--relay-ip", "11.76.0.1"]
    command(*args, "--tls-cert", temp / "missing.pem", "--tls-key", temp / "missing.key", success=False)
    assert not list(data.iterdir()), "失败初始化遗留半成品导致无法重试"
    command(*args)
    cfg = json.loads((data / "config.json").read_text())
    assert cfg["relay"]["enabled"] and cfg["relay"]["min_port"] == 49152
    before = {p.name: p.read_bytes() for p in data.iterdir() if p.is_file()}
    command(*args, success=False)
    assert before == {p.name: p.read_bytes() for p in data.iterdir() if p.is_file()}

    data = temp / "wizard"
    secret = "Tui-secret-" + uuid.uuid4().hex
    child, output = terminal(binary)
    choose(child, "部署方式")
    answer(child, "私有状态目录", str(data))
    answer(child, "服务器HTTPS地址", f"https://127.0.0.1:{port()}")
    answer(child, "TURN公网IPv4", "11.76.0.1")
    answer(child, "HTTPS监听地址", f"127.0.0.1:{port()}")
    for prompt in ("TURN UDP监听地址", "UDP分配端口起点", "UDP分配端口终点", "每设备双向字节/秒", "每设备双向数据包/秒"):
        answer(child, prompt)
    answer(child, "导入已有CA证书链与私钥？", "n")
    choose(child, "下一步")
    answer(child, "本实例用户名", "wizard_user")
    answer(child, "密码（10–128字符；新账号须含大写、小写、英文符号，不显示）", secret)
    answer(child, "再次输入密码", secret)
    finish(child)
    assert secret not in output.getvalue(), "密码被终端回显"
    assert secret.encode() not in (data / "config.json").read_bytes()
    cert = (data / "tls-cert.pem").read_bytes()

    child, output = terminal(binary)
    choose(child, "部署方式")
    answer(child, "私有状态目录", str(data))
    child.expect_exact("发现已有配置")
    choose(child, "下一步", 4)
    answer(child, "启用标准TURN中继？", "n")
    choose(child, "账号注册模式", 2)
    answer(child, "导入注册表JSON文件")
    finish(child)
    cfg = json.loads((data / "config.json").read_text())
    assert cfg["relay"] is None and cfg["registration_mode"] == "closed"
    assert (data / "tls-cert.pem").read_bytes() == cert
    assert list(data.glob("config.json.backup-*"))
    command(binary, "check", "--config", data / "config.json")

    plan = temp / "cf-plan"
    child, output = terminal(binary)
    choose(child, "部署方式", 1)
    answer(child, "CF项目名")
    choose(child, "当前阶段", 1)
    answer(child, "CF源码包cf-edge目录", str(root / "cf-edge"))
    answer(child, "实际Worker HTTPS域名", "https://worker.example.com")
    answer(child, "实际Pages HTTPS origin", "https://onexus.pages.dev")
    answer(child, "D1 database_id", str(uuid.uuid4()))
    answer(child, "KV namespace id", uuid.uuid4().hex)
    answer(child, "输出私有配置目录", str(plan))
    finish(child)
    moved = temp / "moved-cf-plan"
    shutil.move(plan, moved)
    config = json.loads((moved / "wrangler.json").read_text())
    assert not Path(config["main"]).is_absolute() and (moved / config["main"]).is_file()
    assert (moved / config["env"]["control2"]["d1_databases"][0]["migrations_dir"]).is_dir()
    assert (moved / "webui/_headers").is_file()
    assert str(temp) not in (moved / "deploy.sh").read_text()
    command("bash", "-n", moved / "deploy.sh")


def main():
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert sys.platform == "linux"
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="onexus-setup-") as temp:
        check(Path(sys.argv[1]).resolve() / "onexus-setup", root, Path(temp))
    (root / "dist").mkdir(exist_ok=True)
    (root / "dist/setup-verification.json").write_text(json.dumps({"result":"passed","real_pty":True,"secret_echo":False,"initialization_retry":True,"existing_config_edit":True,"cf_bundle_relocation":True}) + "\n")


if __name__ == "__main__":
    main()
