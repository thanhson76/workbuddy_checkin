# -*- coding: utf-8 -*-
"""面板管理员认证、高强度密码哈希、会话令牌与防爆破限流模块。"""

import hashlib
import hmac
import secrets
import threading
import time
from http.cookies import SimpleCookie

from .storage import PanelStore

SESSION_COOKIE_NAME = "wb_panel_session"
MAX_LOGIN_FAILURES = 5
LOGIN_WINDOW_SECONDS = 300
MIN_SESSION_TTL_HOURS = 1
MAX_SESSION_TTL_HOURS = 24 * 365


def hash_password(password: str, salt_hex: str = "") -> tuple:
    """使用标准库 scrypt 算法生成加盐密码摘要，返回 (盐值十六进制, 摘要十六进制)。"""
    raw = str(password or "").encode("utf-8")
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.scrypt(raw, salt=salt, n=2**14, r=8, p=1, dklen=32)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    """以常量时间比对管理员密码，防止时序侧信道攻击。"""
    if not password or not salt_hex or not expected_hash_hex:
        return False
    try:
        _, actual = hash_password(password, salt_hex)
        return hmac.compare_digest(actual, expected_hash_hex)
    except Exception:
        return False


def hash_session_token(raw_token: str) -> str:
    """将随机原始会话令牌做单向哈希后入库，数据库绝不存明文会话。"""
    return hashlib.sha256(str(raw_token or "").encode("utf-8")).hexdigest()


def _clamp_session_ttl_hours(raw_val) -> int:
    """把会话有效期夹紧在安全范围内，防止配置异常导致签发即过期或溢出。"""
    try:
        hours = int(raw_val or 168)
    except (TypeError, ValueError):
        hours = 168
    return max(MIN_SESSION_TTL_HOURS, min(hours, MAX_SESSION_TTL_HOURS))


class AuthManager:
    """管理员登录态与密码安全管理器（含同地址并发防爆破串行化）。"""

    def __init__(self, store: PanelStore):
        self.store = store
        self._ip_locks_guard = threading.Lock()
        self._ip_locks = {}

    def _get_ip_lock(self, client_ip: str) -> threading.Lock:
        """获取指定来源地址的专属互斥锁，并定期清理长期空闲键防止内存增长。"""
        key = str(client_ip or "unknown")[:64]
        now = time.monotonic()
        with self._ip_locks_guard:
            if len(self._ip_locks) > 512:
                stale_keys = [
                    k
                    for k, (lk, ts) in self._ip_locks.items()
                    if (now - ts) > 600 and not lk.locked()
                ]
                for k in stale_keys:
                    self._ip_locks.pop(k, None)
            entry = self._ip_locks.get(key)
            if entry is None:
                lk = threading.Lock()
                self._ip_locks[key] = (lk, now)
                return lk
            lk = entry[0]
            self._ip_locks[key] = (lk, now)
            return lk

    def is_initialized(self) -> bool:
        """检查是否已设置管理员密码。"""
        auth_cfg = self.store.load_config().get("auth") or {}
        return bool(auth_cfg.get("password_salt") and auth_cfg.get("password_hash"))

    def set_password(self, new_password: str, clear_sessions: bool = True) -> None:
        """设置或重置管理员密码，默认立即注销全部旧会话。"""
        pwd = str(new_password or "")
        if len(pwd) < 8:
            raise ValueError("管理员密码长度不能少于 8 位")
        if len(pwd) > 128:
            raise ValueError("管理员密码长度不能超过 128 位")
        if not pwd.strip():
            raise ValueError("管理员密码不能全为空格")
        salt_hex, hash_hex = hash_password(pwd)
        self.store.update_auth_password(salt_hex, hash_hex)
        if clear_sessions:
            self.store.clear_all_sessions()

    def ensure_initial_password(self, explicit_password: str = "") -> tuple:
        """若尚未初始化密码则写入指定密码或生成随机强密码，返回 (是否新初始化, 初始密码明文)。"""
        if self.is_initialized():
            if explicit_password:
                self.set_password(explicit_password, clear_sessions=True)
                return True, explicit_password
            return False, ""
        pwd = explicit_password.strip() if explicit_password else secrets.token_urlsafe(14)
        self.set_password(pwd, clear_sessions=False)
        return True, pwd

    def login(self, password: str, client_ip: str, user_agent: str) -> tuple:
        """校验密码并签发新会话，返回 (是否成功, 原始会话令牌或错误说明, 状态码)。"""
        ip_key = str(client_ip or "unknown").strip()[:64] or "unknown"
        ua_clean = str(user_agent or "").strip()[:180]
        # 同一来源地址串行校验，彻底阻断并发请求绕过失败次数限制
        with self._get_ip_lock(ip_key):
            failures = self.store.count_recent_failures(ip_key, LOGIN_WINDOW_SECONDS)
            if failures >= MAX_LOGIN_FAILURES:
                return False, "密码错误次数过多，请 5 分钟后再试", 429

            auth_cfg = self.store.load_config().get("auth") or {}
            if not auth_cfg.get("password_hash"):
                return False, "面板尚未初始化管理员密码，请在服务器终端运行重置密码命令", 503

            if not verify_password(password, auth_cfg.get("password_salt", ""), auth_cfg.get("password_hash", "")):
                self.store.record_login_attempt(ip_key, False)
                left = max(0, MAX_LOGIN_FAILURES - failures - 1)
                if left == 0:
                    return False, "密码错误，该地址已触发 5 分钟临时锁定", 401
                return False, f"管理员密码错误（还可重试 {left} 次）", 401

            self.store.record_login_attempt(ip_key, True)
            raw_token = secrets.token_urlsafe(32)
            ttl_hours = _clamp_session_ttl_hours(auth_cfg.get("session_ttl_hours"))
            self.store.create_session(hash_session_token(raw_token), ttl_hours * 3600, ip_key, ua_clean)
            return True, raw_token, 200

    def extract_session_token(self, cookie_header: str) -> str:
        """从请求头中解析面板会话令牌。"""
        if not cookie_header:
            return ""
        jar = SimpleCookie()
        try:
            jar.load(cookie_header)
        except Exception:
            return ""
        morsel = jar.get(SESSION_COOKIE_NAME)
        return morsel.value if morsel else ""

    def is_authenticated(self, cookie_header: str) -> bool:
        """判断当前请求是否携带有效登录态。"""
        raw = self.extract_session_token(cookie_header)
        if not raw:
            return False
        return self.store.verify_session(hash_session_token(raw))

    def logout(self, cookie_header: str) -> None:
        """注销当前请求的会话令牌。"""
        raw = self.extract_session_token(cookie_header)
        if raw:
            self.store.delete_session(hash_session_token(raw))

    def build_set_cookie_header(self, raw_token: str, is_https: bool = False) -> str:
        """构造防脚本窃取与防跨站伪造的会话响应头。"""
        ttl_hours = _clamp_session_ttl_hours(self.store.load_config().get("auth", {}).get("session_ttl_hours"))
        parts = [
            f"{SESSION_COOKIE_NAME}={raw_token}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            f"Max-Age={ttl_hours * 3600}",
        ]
        if is_https:
            parts.append("Secure")
        return "; ".join(parts)

    def build_clear_cookie_header(self, is_https: bool = False) -> str:
        """构造清空会话的响应头。"""
        parts = [
            f"{SESSION_COOKIE_NAME}=",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Max-Age=0",
        ]
        if is_https:
            parts.append("Secure")
        return "; ".join(parts)
