"""MiWiFi's normal local login, using a private password-equivalent verifier."""
import hashlib
import json
import os
import re
import secrets
import time
from urllib.parse import urlencode
from urllib.request import Request

ROUTER = os.getenv("MIWIFI_URL", "http://miwifi.com/cgi-bin/luci").rstrip("/")


class LoginRejected(ValueError):
    pass


def fetch(opener, path, data=None):
    request = Request(ROUTER + path, data=data, headers={"Referer": ROUTER + "/web"})
    with opener.open(request, timeout=6) as response:
        return response.read(2 * 1024 * 1024).decode()


def login_parameters(opener):
    html = fetch(opener, "/web")
    key = re.search(r"\bkey:\s*'([^']+)'", html)
    device = re.search(r"\bdeviceId\s*=\s*'([^']+)'", html)
    info = json.loads(fetch(opener, "/api/xqsystem/init_info"))
    if key is None or device is None or info.get("code") != 0:
        raise ValueError("无法确认小米主路由的登录参数")
    algorithm = "sha256" if str(info.get("newEncryptMode")) == "1" else "sha1"
    return key[1], device[1], algorithm


def verifier(password, parameters):
    key, _, algorithm = parameters
    return {
        "algorithm": algorithm,
        "key_fingerprint": hashlib.sha256(key.encode()).hexdigest(),
        "digest": hashlib.new(algorithm, (password + key).encode()).hexdigest(),
    }


def login(opener, credential, parameters=None):
    key, device, algorithm = parameters or login_parameters(opener)
    digest = credential.get("digest", "")
    if (credential.get("algorithm") != algorithm
            or credential.get("key_fingerprint") != hashlib.sha256(key.encode()).hexdigest()
            or not re.fullmatch(r"[a-f0-9]{%d}" % (2 * hashlib.new(algorithm).digest_size), digest)):
        raise LoginRejected("主路由登录参数变化，需要更新凭据")
    nonce = f"0_{device}_{int(time.time())}_{secrets.randbelow(10000)}"
    challenge = hashlib.new(algorithm, (nonce + digest).encode()).hexdigest()
    body = urlencode({"username": "admin", "password": challenge, "nonce": nonce, "logtype": 2}).encode()
    result = json.loads(fetch(opener, "/api/xqsystem/login", body))
    session = result.get("token") or ""
    if result.get("code") != 0 or not re.fullmatch(r"[a-fA-F0-9]{32}", session):
        raise LoginRejected("主路由拒绝自动登录，请更新采集凭据")
    return session
