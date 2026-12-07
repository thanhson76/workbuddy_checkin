# -*- coding: utf-8 -*-
"""WorkBuddy Global客户端：网页 OAuth 登录, 令牌Refresh与每日Check incredits领取。

接口对齐官方网页登录流程（state 申请 + token 轮询）与Global计费域名
（www.workbuddy.ai / www.codebuddy.ai）的Check in, 福利与余额接口。
"""

import base64
import json
import os
import re
import secrets
import threading
import time

import requests

GLOBAL_BASE = "https://www.workbuddy.ai"
CODEBUDDY_AI_BASE = "https://www.codebuddy.ai"
API_PREFIX = "/v2/plugin"
CLIENT_UA = "CLI/2.63.2 CodeBuddy/2.63.2"
HTTP_TIMEOUT_SEC = 30
OAUTH_TTL_SEC = 10 * 60

BENEFIT_STATUS_PATHS = {
    "compensation": "/billing/meter/compensation-status",
    "gift": "/billing/meter/check-gift-claimed",
}
BENEFIT_CLAIM_PATHS = {
    "compensation": "/billing/meter/claim-compensation",
    "gift": "/billing/meter/claim-gift",
}
BENEFIT_LABELS = {"compensation": "Compensation", "gift": "Newcomer gift"}

_sessions = {}
_sessions_lock = threading.Lock()


class IntlError(Exception):
    """Global接口通用错误。"""


class IntlAuthError(IntlError):
    """Credential expired，需要重新登录。"""


def _session() -> requests.Session:
    sess = requests.Session()
    # 服务器直连官方域名；本地调试可设 WB_TRUST_ENV=1 走系统代理
    sess.trust_env = os.environ.get("WB_TRUST_ENV") == "1"
    return sess


def base_for_domain(domain: str) -> str:
    host = str(domain or "").strip().lower()
    if host == "codebuddy.ai" or host.endswith(".codebuddy.ai"):
        return CODEBUDDY_AI_BASE
    return GLOBAL_BASE


def _num(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _parse_envelope(resp: requests.Response) -> dict:
    try:
        env = resp.json()
    except Exception:
        raise IntlError(f"WorkBuddy returned non-JSON content (HTTP {resp.status_code}）")
    if not isinstance(env, dict):
        raise IntlError(f"WorkBuddy returned unexpected content (HTTP {resp.status_code}）")
    code = env.get("code")
    if resp.status_code in (401, 403):
        raise IntlAuthError("WorkBuddy rejected the current credentials; sign in again")
    if resp.status_code >= 400 or code not in (0, 200):
        msg = str(env.get("msg") or env.get("message") or env.get("error") or "")[:200]
        raise IntlError(msg or f"WorkBuddy request failed (HTTP {resp.status_code}）")
    data = env.get("data")
    return data if isinstance(data, dict) else {}


def _post_json(url: str, headers: dict, body: dict) -> dict:
    try:
        resp = _session().post(url, headers=headers, json=body or {}, timeout=HTTP_TIMEOUT_SEC)
    except requests.RequestException as exc:
        raise IntlError(f"Cannot reach WorkBuddy service ({exc.__class__.__name__}）")
    return _parse_envelope(resp)


def _get_json(url: str, headers: dict) -> dict:
    try:
        resp = _session().get(url, headers=headers, timeout=HTTP_TIMEOUT_SEC)
    except requests.RequestException as exc:
        raise IntlError(f"Cannot reach WorkBuddy service ({exc.__class__.__name__}）")
    return _parse_envelope(resp)


# ---------------- 网页 OAuth 登录 ----------------

def oauth_start() -> dict:
    """申请登录 state 与网页登录地址，返回 login_id 与授权链接。"""
    data = _post_json(
        f"{GLOBAL_BASE}{API_PREFIX}/auth/state?platform=workbuddy",
        {"Content-Type": "application/json", "Accept": "application/json"},
        {},
    )
    state = str(data.get("state") or data.get("State") or "")
    if not state:
        raise IntlError("WorkBuddy did not issue a login state; try again later")
    auth_url = str(data.get("authUrl") or data.get("auth_url") or data.get("url") or "")
    if not auth_url:
        auth_url = f"{GLOBAL_BASE}/login?state={state}"
    login_id = "wbo_" + secrets.token_hex(16)
    with _sessions_lock:
        _sessions[login_id] = {"state": state, "expires_at": time.time() + OAUTH_TTL_SEC}
    return {"login_id": login_id, "auth_url": auth_url, "expires_in": OAUTH_TTL_SEC}


def _fetch_profile(base: str, access_token: str, domain: str) -> dict:
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json, text/plain, */*",
        "X-Requested-With": "XMLHttpRequest",
        "Origin": base,
        "Referer": f"{base}/",
        "User-Agent": "CLI/2.63.2 CodeBuddy/2.63.2",
    }
    if domain:
        headers["X-Domain"] = domain
    try:
        data = _get_json(f"{base}{API_PREFIX}/login/account", headers)
    except IntlError:
        return {}
    return extract_identity(data)


_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def _walk_strings(value, key, out, depth=0):
    if depth > 4 or value is None:
        return
    if isinstance(value, (str, int, float)):
        out.append((str(key or "").lower(), str(value)))
        return
    if isinstance(value, list):
        for item in value:
            _walk_strings(item, key, out, depth + 1)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            _walk_strings(v, k, out, depth + 1)


def _decode_jwt_payload(token: str) -> dict:
    parts = str(token or "").split(".")
    if len(parts) != 3:
        return {}
    try:
        b64 = parts[1].replace("-", "+").replace("_", "/")
        b64 += "=" * ((4 - len(b64) % 4) % 4)
        payload = json.loads(base64.b64decode(b64))
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def extract_identity(*sources) -> dict:
    """从资料/令牌载荷的任意层级提取账号标识，优先邮箱作为展示名。"""
    found = []
    for source in sources:
        _walk_strings(source, "", found)

    def by_key(*keys):
        for key in keys:
            for k, v in found:
                if k == key and v.strip():
                    return v.strip()
        return ""

    email = by_key("email", "mail", "useremail", "accountemail", "emailaddress")
    if not email:
        for _k, v in found:
            if _EMAIL_RE.match(v.strip()):
                email = v.strip()
                break
    return {
        "uid": by_key("uid", "userid", "user_id", "sub", "uin", "id"),
        "uin": by_key("uin"),
        "nickname": by_key(
            "nickname", "displayname", "display_name", "name", "username",
            "user_name", "accountname", "account_name", "realname", "real_name",
        ),
        "email": email,
        "enterprise_id": by_key("enterpriseid", "enterprise_id", "tenantid", "tenant_id"),
        "domain": by_key("domain"),
    }


def oauth_poll(login_id: str) -> dict:
    """轮询登录Result；未完成返回 done=False，完成返回账号凭据字典。"""
    with _sessions_lock:
        sess = _sessions.get(str(login_id or ""))
    if sess is None:
        return {"done": True, "error": "Login session not found; start login again"}
    if sess["expires_at"] <= time.time():
        with _sessions_lock:
            _sessions.pop(str(login_id), None)
        return {"done": True, "error": "Login timed out; start login again"}
    try:
        data = _get_json(
            f"{GLOBAL_BASE}{API_PREFIX}/auth/token?state={sess['state']}",
            {"Accept": "application/json"},
        )
    except IntlError:
        return {"done": False}
    access_token = str(data.get("accessToken") or "")
    if not access_token:
        return {"done": False}
    domain = str(data.get("domain") or "")
    profile = _fetch_profile(GLOBAL_BASE, access_token, domain)
    identity = extract_identity(profile, data, _decode_jwt_payload(access_token))
    now_ms = int(time.time() * 1000)
    expires_in = _num(data.get("expiresIn") or data.get("expires_in"))
    refresh_expires_in = _num(data.get("refreshExpiresIn") or data.get("refresh_expires_in"))
    account = {
        "access_token": access_token,
        "refresh_token": str(data.get("refreshToken") or ""),
        "expires_at_ms": now_ms + int(expires_in * 1000) if expires_in > 0 else 0,
        "refresh_expires_at_ms": now_ms + int(refresh_expires_in * 1000) if refresh_expires_in > 0 else 0,
        "domain": domain or identity.get("domain") or "www.workbuddy.ai",
        "uid": identity.get("uid", ""),
        "uin": identity.get("uin", ""),
        "nickname": identity.get("nickname", ""),
        "email": identity.get("email", ""),
        "enterprise_id": identity.get("enterprise_id", ""),
    }
    with _sessions_lock:
        _sessions.pop(str(login_id), None)
    return {"done": True, "account": account}


# ---------------- 令牌Refresh与Check in ----------------

def _billing_headers(acct: dict) -> dict:
    headers = {
        "Authorization": f"Bearer {acct.get('access_token') or ''}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if acct.get("uid"):
        headers["X-User-Id"] = str(acct["uid"])
    if acct.get("enterprise_id"):
        headers["X-Enterprise-Id"] = str(acct["enterprise_id"])
        headers["X-Tenant-Id"] = str(acct["enterprise_id"])
    if acct.get("domain"):
        headers["X-Domain"] = str(acct["domain"])
    return headers


def refresh_account(acct: dict) -> dict:
    """RefreshAccess token，Success返回更新后的账号字典，Failed抛 IntlAuthError。"""
    refresh_token = str(acct.get("refresh_token") or "")
    if not refresh_token:
        raise IntlAuthError("Account has no refresh token; sign in globally again")
    base = base_for_domain(acct.get("domain") or "")
    headers = {
        "Accept": "application/json, text/plain, */*",
        "X-Requested-With": "XMLHttpRequest",
        "Origin": base,
        "Referer": f"{base}/",
        "User-Agent": CLIENT_UA,
        "X-Refresh-Token": refresh_token,
        "X-Auth-Refresh-Source": "workbuddy",
    }
    if acct.get("enterprise_id"):
        headers["X-Enterprise-Id"] = str(acct["enterprise_id"])
    try:
        data = _post_json(f"{base}{API_PREFIX}/auth/token/refresh", headers, {})
    except IntlAuthError:
        raise
    except IntlError as exc:
        raise IntlAuthError(f"Token refresh failed: {exc}")
    access_token = str(data.get("accessToken") or "")
    if not access_token:
        raise IntlAuthError("Token refresh returned no access token; sign in globally again")
    out = dict(acct)
    out["access_token"] = access_token
    new_rt = str(data.get("refreshToken") or "")
    if new_rt:
        out["refresh_token"] = new_rt
    expires_in = _num(data.get("expiresIn") or data.get("expires_in"))
    if expires_in > 0:
        out["expires_at_ms"] = int(time.time() * 1000) + int(expires_in * 1000)
    if data.get("domain"):
        out["domain"] = str(data["domain"])
    return out


def _ensure_fresh(acct: dict) -> dict:
    expires_at_ms = int(acct.get("expires_at_ms") or 0)
    if expires_at_ms > int(time.time() * 1000) + 60_000 and acct.get("access_token"):
        return dict(acct)
    return refresh_account(acct)


def fetch_checkin_status(acct: dict) -> dict:
    base = base_for_domain(acct.get("domain") or "")
    data = _post_json(f"{base}/v2/billing/meter/checkin-activity-status", _billing_headers(acct), {})
    return {
        "active": data.get("active") is True,
        "today_checked_in": data.get("today_checked_in") is True,
        "streak_days": int(_num(data.get("streak_days"))),
        "daily_credit": _num(data.get("daily_credit")),
        "today_credit": _num(data.get("today_credit")),
        "total_credits": _num(data.get("total_credits")),
    }


def claim_daily_checkin(acct: dict) -> dict:
    base = base_for_domain(acct.get("domain") or "")
    data = _post_json(f"{base}/v2/billing/meter/daily-checkin", _billing_headers(acct), {})
    return {"credit": _num(data.get("credit")), "streak_days": int(_num(data.get("streak_days")))}


def fetch_benefits(acct: dict) -> list:
    base = base_for_domain(acct.get("domain") or "")
    out = []
    for kind, path in BENEFIT_STATUS_PATHS.items():
        try:
            data = _post_json(f"{base}{path}", _billing_headers(acct), {})
        except IntlError:
            continue
        out.append(
            {
                "kind": kind,
                "active": data.get("active") is True,
                "claimed": data.get("claimed") is True,
                "credit_num": _num(data.get("credit_num")),
            }
        )
    return out


def claim_benefit(acct: dict, kind: str) -> None:
    base = base_for_domain(acct.get("domain") or "")
    _post_json(f"{base}{BENEFIT_CLAIM_PATHS[kind]}", _billing_headers(acct), {})


def fetch_credits_remain(acct: dict):
    base = base_for_domain(acct.get("domain") or "")
    try:
        data = _post_json(
            f"{base}/v2/billing/meter/get-user-resource",
            _billing_headers(acct),
            {"PageNumber": 1, "PageSize": 100, "ProductCode": "p_tcaca"},
        )
    except IntlError:
        return None
    response = data.get("Response") if isinstance(data.get("Response"), dict) else {}
    payload = response.get("Data") if isinstance(response.get("Data"), dict) else {}
    accounts = payload.get("Accounts") if isinstance(payload.get("Accounts"), list) else []
    if not accounts:
        return None
    return sum(_num(a.get("CapacityRemain")) for a in accounts if isinstance(a, dict))


def refresh_identity(acct: dict) -> dict:
    """只Refresh令牌并拉取账号标识（邮箱/昵称/uid），不执行Check in。"""
    work = _ensure_fresh(acct)
    profile = _fetch_profile(
        base_for_domain(work.get("domain") or ""),
        str(work.get("access_token") or ""),
        str(work.get("domain") or ""),
    )
    identity = extract_identity(profile, _decode_jwt_payload(str(work.get("access_token") or "")))
    return {
        "access_token": work.get("access_token") or "",
        "refresh_token": work.get("refresh_token") or "",
        "expires_at_ms": int(work.get("expires_at_ms") or 0),
        "domain": work.get("domain") or identity.get("domain") or "",
        "uid": identity.get("uid") or work.get("uid") or "",
        "uin": identity.get("uin") or work.get("uin") or "",
        "nickname": identity.get("nickname") or work.get("nickname") or "",
        "email": identity.get("email") or work.get("email") or "",
        "enterprise_id": identity.get("enterprise_id") or work.get("enterprise_id") or "",
    }


def run_account(acct: dict, mode: str = "full") -> dict:
    """执行单个Global账号的一轮任务，返回Result与可能轮换的令牌。"""
    try:
        work = _ensure_fresh(acct)
    except IntlAuthError as exc:
        return {"status": "auth_failed", "message": str(exc), "summary": {}, "tokens": None}
    profile = {}
    if not (work.get("email") and work.get("nickname") and (work.get("uid") or work.get("uin"))):
        profile = _fetch_profile(
            base_for_domain(work.get("domain") or ""),
            str(work.get("access_token") or ""),
            str(work.get("domain") or ""),
        )
        profile = extract_identity(profile, _decode_jwt_payload(str(work.get("access_token") or "")))
        for field in ("uid", "uin", "nickname", "email", "enterprise_id"):
            if profile.get(field) and not work.get(field):
                work[field] = profile[field]
    tokens = None
    rotated = (
        work.get("access_token") != acct.get("access_token")
        or work.get("refresh_token") != acct.get("refresh_token")
    )
    if rotated or any(profile.get(f) for f in ("uid", "uin", "nickname", "email", "enterprise_id")):
        tokens = {
            "access_token": work.get("access_token") or "",
            "refresh_token": work.get("refresh_token") or "",
            "expires_at_ms": int(work.get("expires_at_ms") or 0),
            "domain": work.get("domain") or "",
            "uid": work.get("uid") or "",
            "uin": work.get("uin") or "",
            "nickname": work.get("nickname") or "",
            "email": work.get("email") or "",
            "enterprise_id": work.get("enterprise_id") or "",
        }
    if mode == "refresh":
        return {"status": "ok", "message": "Refresh tokenRenewSuccess", "summary": {}, "tokens": tokens}
    try:
        status = fetch_checkin_status(work)
        claimed_today = 0.0
        benefit_notes = []
        if mode in ("full", "sign_retry"):
            if status["active"] and not status["today_checked_in"]:
                claim = claim_daily_checkin(work)
                claimed_today = claim["credit"]
                status = fetch_checkin_status(work)
            for benefit in fetch_benefits(work):
                if benefit["active"] and not benefit["claimed"]:
                    try:
                        claim_benefit(work, benefit["kind"])
                        benefit_notes.append(f"{BENEFIT_LABELS.get(benefit['kind'], benefit['kind'])} +{benefit['credit_num']:g}")
                    except IntlError:
                        pass
        remain = fetch_credits_remain(work)
        if remain is None:
            remain = status["total_credits"]
        summary = {
            "credits_text": f"{remain:g} credits",
            "credits_num": remain,
            "credits_expiry": "",
            "usage_text": "",
            "level": "",
            "checkin_streak": status["streak_days"],
            "active_streak": status["streak_days"],
            "energy": "",
            "unfinished": [],
            "all_done": True,
        }
        if mode == "query":
            msg = f"Global status checked; streak {status['streak_days']} days, balance {remain:g} credits"
        elif not status["active"]:
            msg = "No check-in activity is currently active"
        elif claimed_today > 0:
            msg = f"Checked in today +{claimed_today:g} credits; streak {status['streak_days']} 天"
        else:
            msg = f"Already checked in today; streak {status['streak_days']} 天"
        if benefit_notes:
            msg += "; benefits claimed: " + ", ".join(benefit_notes)
        return {"status": "ok", "message": msg, "summary": summary, "tokens": tokens}
    except IntlAuthError as exc:
        return {"status": "auth_failed", "message": f"Credential expired; sign in globally again ({exc}）", "summary": {}, "tokens": tokens}
    except IntlError as exc:
        return {"status": "error", "message": str(exc), "summary": {}, "tokens": tokens}
