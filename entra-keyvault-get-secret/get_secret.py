# -*- coding: utf-8 -*-
"""Blue Prism process "SUB - Azure Secret ID Update" 的 Python 复刻。

用纯 REST API（无 SDK，只依赖 requests）实现，对应 BP 流程的每一步:
  Scheduler(per UID) 定时触发本脚本，脚本读 4 个 session 变量作为输入:
    1) API Client ID      -> 服务主体的 client_id（用于认证）
    2) API Client Secret  -> 服务主体的 client_secret
    3) KeyVault Name      -> Key Vault 名称
    4) Secret Name        -> 要读取的 secret 名称
    外加 1 个 static: KeyVault Scope -> https://vault.azure.net/.default

流程步骤:
  步骤1 从本地 Credential Manager(credential.ini) 读取旧值:
        Client ID / Current Client Secret / Expiry Date
  步骤2 请求 token:
        POST https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token
        body: grant_type=client_credentials&client_id=<API Client ID>
              &client_secret=<API Client Secret>&scope=<KeyVault Scope>
        header: Content-Type: application/x-www-form-urlencoded
  步骤3 调用 GetSecret():
        GET https://<KeyVault Name>.vault.azure.net/secrets/<Secret Name>?api-version=7.1
        header: Authorization: Bearer <token>
        不指定版本即返回最新版本，响应 JSON 的 value 字段就是最新 client secret
  步骤4 把最新值更新回本地 Credential Manager（Secret ID Update）

用法:
  python get_secret.py                 # 走完整 update 流程（读旧值 -> 取新值 -> 更新）
  python get_secret.py --no-update     # 只取最新值，不写回本地
  python get_secret.py --versions      # 列出所有版本及时间
  python get_secret.py --version <id>  # 读取指定版本（只读）
  python get_secret.py -q              # 只输出明文 value，方便被别的脚本接住
  python get_secret.py --output .secret
  python get_secret.py --diagnose      # 只读诊断 403 根因（权限/防火墙/配置），不写任何文件

网络:
  - token 端点(login.microsoftonline.com)走公司代理，用 CONFIG 的 PROXY + CA_BUNDLE
  - Key Vault(*.vault.azure.net)不走代理，强制直连（trust_env=False，忽略系统/环境变量代理）

注意:
  - 服务主体的 client_secret(API Client Secret) 本身也是机密，请用环境变量，勿提交 git。
  - 用于认证的服务主体需有该 Key Vault 的 "Key Vault Secrets User" 权限（或访问策略 Get）。
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from configparser import ConfigParser
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

import requests

# =====================================================================
# 1) 需要你修改的配置（对应 BP 的 4 个 session 变量 + 2 个 static；可用同名环境变量覆盖）
# =====================================================================
CONFIG = {
    # 租户(目录) ID，token URI 用；填完整 GUID 或租户域名
    "TENANT_ID": "280bf41d-bf29-4912-9f4a-42def550b467",
    # session var 1: 用于认证的服务主体 client_id（不是业务应用的 client_id）
    "API_CLIENT_ID": "fdcdc6b6-f65c-44c3-a584-1891b0d8920f",
    # session var 2: 服务主体的 client_secret
    "API_CLIENT_SECRET": "",
    # session var 3: Key Vault 名称（纯名字，不带 .vault.azure.net）
    "KEYVAULT_NAME": "keyvaultkenliang1126",
    # session var 4: 要读取的 secret 名称
    "SECRET_NAME": "entra-oidc-client-secret",
    # static: Key Vault 的 scope；中国区改成 "https://vault.azure.cn/.default"
    "KEYVAULT_SCOPE": "https://vault.azure.net/.default",
    # static: Key Vault REST API 版本；流程里用 7.1，也可改 7.4
    "API_VERSION": "7.4",
    # static: 访问 login.microsoftonline.com(token 端点)的出站代理，形如 "http://proxy.corp.example.com:8080"
    #   需要认证时 "http://user:password@proxy.corp.example.com:8080"（密码里的 @ : / 需 URL 编码，@ -> %40）
    #   留空则沿用环境变量 HTTPS_PROXY / HTTP_PROXY；都没有就直连
    "PROXY": "",
    # static: 公司根证书 PEM 路径（代理做 HTTPS 检查/中间人时用于校验证书链）
    #   多个根证书可 cat 合并成一个 .pem；留空则只用默认证书库
    "CA_BUNDLE": "",
}

ENV_MAP = {
    "TENANT_ID": "TENANT_ID",
    "API_CLIENT_ID": "API_CLIENT_ID",
    "API_CLIENT_SECRET": "API_CLIENT_SECRET",
    "KEYVAULT_NAME": "KEYVAULT_NAME",
    "SECRET_NAME": "SECRET_NAME",
    "PROXY": "PROXY",
    "CA_BUNDLE": "CA_BUNDLE",
}

# 本地 Credential Manager 的模拟：一个 ini 文件，存业务应用当前的 Client ID / Secret / Expiry Date
CREDENTIAL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "credential.ini")

# AADSTS 常见错误提示
TOKEN_ERROR_HINTS = {
    700016: "client_id 在该租户中不存在（检查 API_CLIENT_ID 和 TENANT_ID）。",
    7000215: "client_secret 错误（检查 API_CLIENT_SECRET）。",
    70011: "scope 无效（默认应为 https://vault.azure.net/.default）。",
    90002: "租户不存在或不可达（检查 TENANT_ID）。",
    65001: "服务主体未被授权访问该资源/scope。",
    7000218: "请求缺少客户端凭据。",
}


def _config(key: str) -> str:
    """配置读取：环境变量优先，其次 CONFIG。"""
    env_name = ENV_MAP.get(key)
    if env_name:
        value = os.environ.get(env_name, "").strip()
        if value:
            return value
    return str(CONFIG.get(key, "")).strip()


# =====================================================================
# 步骤1: 读取/更新本地 Credential Manager（模拟 BP Credential Manager）
# =====================================================================
def read_credential() -> dict[str, str]:
    """从 credential.ini 读取旧的 Client ID / Current Client Secret / Expiry Date。"""
    parser = ConfigParser()
    if not os.path.exists(CREDENTIAL_FILE):
        return {}
    parser.read(CREDENTIAL_FILE, encoding="utf-8")
    if not parser.has_section("credential"):
        return {}
    return {
        "client_id": parser.get("credential", "client_id", fallback=""),
        "client_secret": parser.get("credential", "client_secret", fallback=""),
        "expiry_date": parser.get("credential", "expiry_date", fallback=""),
    }


def save_credential(client_id: str, client_secret: str, expiry_date: str) -> None:
    """把最新的 client secret（及过期日期）写回 credential.ini。"""
    parser = ConfigParser()
    parser["credential"] = {
        "client_id": client_id,
        "client_secret": client_secret,
        "expiry_date": expiry_date,
    }
    with open(CREDENTIAL_FILE, "w", encoding="utf-8") as f:
        parser.write(f)


# =====================================================================
# 出站网络策略
#   token 端点(login.microsoftonline.com): 走公司代理 + 公司 CA 根证书校验
#   Key Vault(*.vault.azure.net): 不走代理，强制直连（忽略系统/环境变量代理）
# =====================================================================
def tls_verify() -> str | bool:
    """requests 的 verify 参数: 配了公司根证书就用它, 否则用默认证书库。"""
    return _config("CA_BUNDLE") or True


def proxies() -> dict[str, str] | None:
    """requests 的 proxies 参数; 未配置时返回 None, 由 requests 读取环境变量。"""
    raw = _config("PROXY")
    if not raw:
        return None
    return {"http": raw, "https": raw}


def _vault_session() -> requests.Session:
    """Key Vault 专用 session: trust_env=False 后不读 HTTP(S)_PROXY，也不会把系统代理带上。"""
    session = requests.Session()
    session.trust_env = False
    return session


def _vault_get(url: str, **kwargs) -> requests.Response:
    with _vault_session() as session:
        return session.get(url, verify=tls_verify(), timeout=30, **kwargs)


# =====================================================================
# 步骤2: 请求 token（client_credentials）
# =====================================================================
def get_token() -> str:
    """按 BP 流程请求 access token（经公司代理）。"""
    url = f"https://login.microsoftonline.com/{_config('TENANT_ID')}/oauth2/v2.0/token"
    # 等价 body 字符串（注意：不能加单引号）:
    #   grant_type=client_credentials&client_id=<API Client ID>&client_secret=<API Client Secret>&scope=<KeyVault Scope>
    body = urlencode({
        "grant_type": "client_credentials",
        "client_id": _config("API_CLIENT_ID"),
        "client_secret": _config("API_CLIENT_SECRET"),
        "scope": _config("KEYVAULT_SCOPE"),
    })
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    try:
        resp = requests.post(
            url, data=body, headers=headers, timeout=30,
            verify=tls_verify(), proxies=proxies(),
        )
    except requests.exceptions.SSLError as exc:
        raise SystemExit(
            "请求 token 时 TLS 校验失败（通常是代理做了 HTTPS 检查/中间人）。\n"
            + "把公司根证书 PEM 路径填到 CONFIG 的 CA_BUNDLE 或环境变量 CA_BUNDLE。\n"
            + f"原始错误: {exc}"
        )
    except requests.exceptions.ProxyError as exc:
        raise SystemExit(
            "无法通过代理访问 login.microsoftonline.com。\n"
            + "检查 CONFIG 的 PROXY 格式（http://主机:端口，需认证写成 http://user:pass@主机:端口）。\n"
            + f"原始错误: {exc}"
        )

    try:
        data = resp.json()
    except ValueError:
        data = {}

    if resp.status_code != 200 or "access_token" not in data:
        hint = ""
        for code in data.get("error_codes") or []:
            try:
                hint = TOKEN_ERROR_HINTS.get(int(code), "")
            except (TypeError, ValueError):
                continue
            if hint:
                break
        err = data.get("error_description") or data.get("error") or resp.text
        raise SystemExit(
            f"换取 access token 失败 (HTTP {resp.status_code}): {err}\n"
            + (f"提示: {hint}\n" if hint else "")
        )
    return data["access_token"]


# =====================================================================
# 步骤3: GetSecret() —— 读取最新版本 secret
# =====================================================================
def _vault_base() -> str:
    return f"https://{_config('KEYVAULT_NAME')}.vault.azure.net"


def get_secret_response(token: str, secret_name: str, version: str | None = None) -> dict[str, Any]:
    """调用 GetSecret()，返回完整 JSON。version 为 None 时即最新版本。"""
    path = f"{_vault_base()}/secrets/{secret_name}"
    if version:
        path += f"/{version}"
    params = {"api-version": _config("API_VERSION")}
    headers = {"Authorization": f"Bearer {token}"}
    resp = _vault_get(path, headers=headers, params=params)

    try:
        body = resp.json()
    except ValueError:
        body = {}

    if resp.status_code == 401:
        raise SystemExit("GetSecret 返回 401: token 无效/过期，或 scope 与云环境不匹配。")
    if resp.status_code == 403:
        raise SystemExit(
            "GetSecret 返回 403: 服务主体没有该 secret 的读取权限。\n"
            + "注意：RBAC 的 'Reader' / 'Key Vault Reader' 只能看元数据，读不到 secret 值，改脚本无法绕过。\n"
            + "需要数据面权限，二选一：\n"
            + "  1) RBAC：分配 'Key Vault Secrets User'，可把 scope 限定到单个 secret，权限最小；\n"
            + "  2) 访问策略：给该服务主体勾选 Secret 的 'Get'（只需 Get，不必 List）。"
        )
    if resp.status_code == 404:
        raise SystemExit(
            f"GetSecret 返回 404: 找不到 secret '{secret_name}'，"
            + "请检查 KEYVAULT_NAME 和 SECRET_NAME 是否正确。"
        )
    if resp.status_code != 200:
        raise SystemExit(f"GetSecret 失败 (HTTP {resp.status_code}): {resp.text}")
    return body


def list_versions(token: str, secret_name: str) -> None:
    """列出 secret 的所有版本及时间（只读）。"""
    path = f"{_vault_base()}/secrets/{secret_name}/versions"
    params = {"api-version": _config("API_VERSION")}
    headers = {"Authorization": f"Bearer {token}"}
    resp = _vault_get(path, headers=headers, params=params)
    body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}

    if resp.status_code == 403:
        raise SystemExit("列出版本返回 403: 服务主体没有读取权限。")
    if resp.status_code == 404:
        raise SystemExit(f"找不到 secret '{secret_name}'。")
    if resp.status_code != 200:
        raise SystemExit(f"列出版本失败 (HTTP {resp.status_code}): {resp.text}")

    versions = body.get("value", [])
    if not versions:
        print("该 secret 没有任何版本记录。")
        return
    print(f"{secret_name} 的版本（新的在前）:")
    for v in versions:
        attrs = v.get("attributes", {})
        print(f"  {v.get('id')}")
        print(
            f"      created={_fmt_ts(attrs.get('created'))}  "
            + f"updated={_fmt_ts(attrs.get('updated'))}  enabled={attrs.get('enabled', True)}"
        )


def _fmt_ts(seconds) -> str:
    if not seconds:
        return "-"
    try:
        return datetime.fromtimestamp(int(seconds), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OSError):
        return str(seconds)


def _expiry_date(seconds) -> str:
    """把 Key Vault 返回的 exp(unix 秒) 转成 YYYY-MM-DD，未设置返回空串。"""
    if not seconds:
        return ""
    try:
        return datetime.fromtimestamp(int(seconds), tz=timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError):
        return ""


def _mask(s: str) -> str:
    if not s:
        return "(空)"
    return s[:6] + "..." if len(s) > 9 else s


def _mask_url(url: str) -> str:
    """代理 URL 里可能带 user:password，展示前把密码打码。"""
    if not url:
        return ""
    parts = urlsplit(url)
    if parts.username and parts.password:
        netloc = f"{parts.username}:***@{parts.hostname}"
        if parts.port:
            netloc += f":{parts.port}"
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    return url


# =====================================================================
# 诊断：--diagnose（只读，不写 credential.ini，不发任何写请求）
# =====================================================================
def _decode_jwt_payload(token: str) -> dict[str, Any]:
    """只解码 payload（不验签），用于看 aud / roles / appid。"""
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _probe(url: str, token: str, label: str, params: dict[str, str] | None = None) -> None:
    """发一次 GET，原样输出状态码/关键 header/响应体摘要。"""
    headers = {"Authorization": f"Bearer {token}"}
    if params is None:
        params = {"api-version": _config("API_VERSION")}
    try:
        resp = _vault_get(url, headers=headers, params=params)
    except Exception as exc:  # noqa: BLE001
        print(f"  [FAIL] {label}")
        print(f"         请求异常（通常是 DNS/网络/防火墙拦截）: {type(exc).__name__}: {exc}")
        return

    print(f"  [{resp.status_code}] {label}")
    interesting = (
        "Content-Type", "WWW-Authenticate", "x-ms-error-code",
        "x-ms-request-id", "x-ms-client-request-id", "Retry-After",
    )
    for name in interesting:
        val = resp.headers.get(name)
        if val:
            print(f"         {name}: {val}")
    text = resp.text or ""
    print(f"         body: {text[:600]}")


def _remote_ip() -> str:
    for candidate in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            r = requests.get(candidate, timeout=8, verify=tls_verify(), proxies=proxies())
            if r.status_code == 200 and r.text.strip():
                return r.text.strip()
        except Exception:  # noqa: BLE001,S112
            continue
    return "(获取失败，可手动访问 https://api.ipify.org 查看出口 IP)"


def diagnose(secret_name: str) -> None:
    """一次运行区分三类根因：token 不对 / 网络防火墙 / 权限角色或访问策略。"""
    vault = _config("KEYVAULT_NAME")
    base = _vault_base()
    api_version = _config("API_VERSION")

    print("=" * 72)
    print("1) 配置解析结果（排除配置串味）")
    print("-" * 72)
    print(f"  TENANT_ID       = {_config('TENANT_ID')}")
    print(f"  API_CLIENT_ID   = {_config('API_CLIENT_ID')}")
    print(f"  API_CLIENT_SECRET = {_mask(_config('API_CLIENT_SECRET'))}")
    print(f"  KEYVAULT_NAME   = {vault}")
    print(f"  SECRET_NAME     = {secret_name}")
    print(f"  KEYVAULT_SCOPE  = {_config('KEYVAULT_SCOPE')}")
    print(f"  API_VERSION     = {api_version}")
    print(f"  PROXY           = {_mask_url(_config('PROXY')) or '(未配置，沿用环境变量 HTTPS_PROXY)'}")
    print(f"  CA_BUNDLE       = {_config('CA_BUNDLE') or '(未配置，用默认证书库)'}")
    print(f"  vault base url  = {base}")
    if "." in vault or "/" in vault or vault.lower() != vault:
        print("  [警告] KEYVAULT_NAME 只能是纯小写名称，不要带 .vault.azure.net / 空格 / 大写。")

    print()
    print("=" * 72)
    print("2) token 内容（只解码不验签）")
    print("-" * 72)
    token = get_token()
    claims = _decode_jwt_payload(token)
    aud = claims.get("aud")
    print(f"  aud   = {aud}")
    print(f"  appid = {claims.get('appid') or claims.get('azp')}")
    print(f"  roles = {claims.get('roles')}")
    print(f"  scp   = {claims.get('scp')}")
    print(f"  tid   = {claims.get('tid')}   (应与 TENANT_ID 一致)")
    print(f"  idtyp = {claims.get('idtyp')}   (app-only token 通常是 'app')")
    expected_aud = "https://vault.azure.net"
    if not str(aud).rstrip("/").startswith(expected_aud) and str(claims.get("idtyp")) != "app":
        print(f"  [异常] aud 不是 {expected_aud}，检查 KEYVAULT_SCOPE。")
    if claims.get("tid") and claims.get("tid") != _config("TENANT_ID"):
        print("  [异常] token 里的 tid 与 TENANT_ID 不一致，说明凭据（client_secret）属于另一个租户。")

    print()
    print("=" * 72)
    print("3) 出口公网 IP（核对 Key Vault 防火墙白名单）")
    print("-" * 72)
    print(f"  本机出口 IP = {_remote_ip()}")
    print("  若 Key Vault 网络设置为'允许从所选网络访问'，该 IP 必须在白名单内或已勾选'允许受信任的 Microsoft 服务'以外的放行项。")

    print()
    print("=" * 72)
    print("4) 探测请求（403 与 secret 名字无关即可判定为权限层/网络层）")
    print("-" * 72)
    # 正常 secret
    _probe(f"{base}/secrets/{secret_name}", token, f"GET /secrets/{secret_name}")
    # 故意不存在的 secret：有权限应得到 404，403 说明请求在授权阶段就被拒
    bogus = f"{secret_name}-definitely-not-exist-{int(datetime.now().timestamp())}"
    _probe(f"{base}/secrets/{bogus}", token, f"GET /secrets/{bogus}  (故意不存在)")
    # 列表：需要 secrets/list 权限
    _probe(f"{base}/secrets", token, "GET /secrets  (列表，需要 List 权限)")
    # 挂载点探测：故意不带 api-version，看 URL 拼接是否正确
    _probe(f"{base}/secrets/{secret_name}", token, "GET 同一 URL（不带 api-version，预期 400 说明 URL 正确）", params={})

    print()
    print("=" * 72)
    print("5) 结论对照表")
    print("-" * 72)
    print("  · 三条都 403，且 body 含 'ForbiddenByFirewall' / 'Client address is not authorized'")
    print("      -> 网络层：Key Vault 防火墙未放行本机出口 IP（或用了 private endpoint）。")
    print("  · 三条都 403，body 只含通用 'Forbidden'")
    print("      -> 权限层：角色不含数据面 secrets/get（RBAC 需 'Key Vault Secrets User'），")
    print("         或访问策略未给该服务主体勾选 Get；注意检查策略/角色绑定的是服务主体对象 ID，不是用户。")
    print("  · 正常 secret 200，故意不存在的返回 404")
    print("      -> 权限正常，问题只在 SECRET_NAME 拼写或该 secret 已被删除/禁用。")
    print("  · 正常 secret 200，但故意不存在的返回 403")
    print("      -> 权限是按 secret 粒度精确分配的（RBAC 作用域到单个 secret），属正常现象；")
    print("         这不是故障，说明权限没问题。")
    print("  · 返回 401 -> token 问题（aud/scope 不匹配），回到第 2 节输出。")
    print("  · 请求异常('请求异常'字样) -> DNS/网络不可达，先确认能否到达 {vault}.vault.azure.net。".format(vault=vault))
    print("=" * 72)


# =====================================================================
# 主流程
# =====================================================================
def run(args) -> None:
    secret_name = args.secret_name or _config("SECRET_NAME")

    if args.diagnose:
        diagnose(secret_name)
        return

    print("[步骤2] 请求 access token ...")
    token = get_token()

    if args.versions:
        list_versions(token, secret_name)
        return

    if args.version:
        # 指定版本：只读展示，不参与 update
        body = get_secret_response(token, secret_name, args.version)
        value = body.get("value", "")
        print(f"[步骤3] 指定版本 {args.version} 的 secret value: {value}")
        return

    print("[步骤3] GetSecret() 读取最新版本 ...")
    body = get_secret_response(token, secret_name)
    value = body.get("value", "")
    attrs = body.get("attributes", {})
    expiry = _expiry_date(attrs.get("exp"))

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(value)
        print(f"已写入 {args.output}")

    if args.quiet:
        print(value)
        return

    print("[步骤1] 读取本地 Credential Manager（credential.ini）的旧值 ...")
    old = read_credential()
    print(f"  Client ID        : {old.get('client_id') or '(未记录)'}")
    print(f"  Current Secret   : {_mask(old.get('client_secret', ''))}")
    print(f"  Expiry Date      : {old.get('expiry_date') or '(未记录)'}")
    print()
    print("  Key Vault 最新 secret :", value)
    print("  过期时间(attributes.exp):", expiry or "未设置")

    if args.no_update:
        print()
        print("（--no-update：只获取，不写回本地 Credential Manager）")
        return

    print("[步骤4] 更新本地 Credential Manager ...")
    if old.get("client_secret") == value:
        print("  结果：最新 secret 与本地一致，无需更新。")
    else:
        save_credential(
            client_id=old.get("client_id", ""),
            client_secret=value,
            expiry_date=expiry or old.get("expiry_date", ""),
        )
        print("  结果：检测到新 secret，已更新 credential.ini。")


def main():
    parser = argparse.ArgumentParser(description="Blue Prism 'Azure Secret ID Update' 流程的 Python 复刻")
    parser.add_argument("secret_name", nargs="?", help="secret 名称（缺省用配置里的 SECRET_NAME）")
    parser.add_argument("--versions", action="store_true", help="列出所有版本（只读）")
    parser.add_argument("--version", help="读取指定版本 ID（只读）")
    parser.add_argument("--no-update", action="store_true", help="只获取最新值，不写回本地")
    parser.add_argument("-q", "--quiet", action="store_true", help="只输出明文 value")
    parser.add_argument("--output", help="把 value 写入指定文件")
    parser.add_argument("--diagnose", action="store_true", help="只读诊断：定位 403 是权限、防火墙还是配置问题")
    args = parser.parse_args()

    missing = [k for k in ("TENANT_ID", "API_CLIENT_ID", "API_CLIENT_SECRET", "KEYVAULT_NAME", "SECRET_NAME")
               if not _config(k)]
    if missing:
        raise SystemExit(
            "以下配置为空，请先在脚本顶部 CONFIG 或环境变量中填写: " + ", ".join(missing)
        )

    run(args)


if __name__ == "__main__":
    main()
