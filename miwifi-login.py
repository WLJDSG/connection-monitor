"""Run on the NAS to obtain a MiWiFi session without storing the admin password."""
import argparse
import getpass
import json
import os
from pathlib import Path
import tempfile
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

from miwifi_auth import fetch, login, login_parameters, verifier

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check login metadata without authenticating")
    parser.add_argument("--remember", action="store_true", help="store a password-equivalent verifier for automatic login")
    parser.add_argument(
        "--credentials-dir", type=Path,
        default=Path(__file__).resolve().parent / "data" / "credentials",
        help="host credentials directory, if overridden in Compose",
    )
    args = parser.parse_args()
    opener = build_opener(ProxyHandler({}), NoRedirect())

    parameters = login_parameters(opener)
    if args.check:
        print("已确认 NAS 能访问主路由登录页和认证参数")
        return

    parent = args.credentials_dir.resolve()
    if not parent.is_dir() or parent.stat().st_mode & 0o077:
        raise ValueError("NAS 的面板私有配置目录不可用")
    password = getpass.getpass("小米主路由管理密码（输入不显示）：")
    if not password:
        raise ValueError("未输入管理密码")
    credential = verifier(password, parameters)
    del password
    session = login(opener, credential, parameters)
    status = json.loads(fetch(opener, f"/;stok={session}/api/misystem/status"))
    if status.get("code") != 0 or not isinstance(status.get("dev"), list):
        raise ValueError("登录后无法读取主路由设备统计")
    directory = parent / "miwifi"
    if not directory.is_dir() or directory.stat().st_mode & 0o007:
        raise ValueError("请先按部署说明创建限制访问的 miwifi 凭证子目录")
    def write(name, value):
        fd, temporary = tempfile.mkstemp(dir=directory)
        try:
            with os.fdopen(fd, "w") as output:
                output.write(value + "\n")
            os.chmod(temporary, 0o440)
            os.replace(temporary, directory / name)
        finally:
            Path(temporary).unlink(missing_ok=True)

    write("session", session)
    if args.remember:
        write("verifier.json", json.dumps(credential))
    print("已在 NAS 私有目录更新会话。流量面板将在下次采样时自动接上。")


if __name__ == "__main__":
    try:
        main()
    except (URLError, ValueError, OSError) as error:
        raise SystemExit(str(error) if isinstance(error, ValueError) and not isinstance(error, json.JSONDecodeError)
                         else "主路由登录或会话文件更新失败")
