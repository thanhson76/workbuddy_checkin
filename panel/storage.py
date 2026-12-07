# -*- coding: utf-8 -*-
"""数据持久化层：配置管理, 令牌保险库, 运行记录数据库与会话存储。"""

import base64
import contextlib
import copy
import datetime
import errno
import json
import math
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

# 北京时区常量（固定东八区，避免依赖系统时区数据包）
TZ_SHANGHAI = datetime.timezone(datetime.timedelta(hours=8))

# 国内版已知合法令牌签发域集合
ALLOWED_ISSUERS = {
    "https://www.codebuddy.cn/auth/realms/copilot",
    "https://www.workbuddy.cn/auth/realms/copilot",
    "https://copilot.tencent.com/auth/realms/copilot",
}

# 标准三段式令牌字符集校验（防止夹杂空格, 换行或控制字符）
JWT_STRICT_RE = re.compile(r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$")
# 账号标识非法控制字符检测
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
# 仅在明显分隔多条凭据时才把 @ 视为换行，避免误拆邮箱账号
AT_TOKEN_SEP_RE = re.compile(r"@(?=(?:eyJ|\+?\d{6,15}:))")
# 运行Log落库上限（防止异常脚本刷屏撑爆数据库）
MAX_STORED_LOG_CHARS = 2 * 1024 * 1024

# 默认定时计划（Beijing time）：覆盖晨签, 午检与 23:00-08:00 Night window
DEFAULT_SCHEDULES = [
    {
        "id": "sch-morning",
        "name": "Morning check-in",
        "time": "07:00",
        "mode": "full",
        "enabled": True,
    },
    {
        "id": "sch-noon",
        "name": "Midday catch-up",
        "time": "12:00",
        "mode": "full",
        "enabled": True,
    },
    {
        "id": "sch-night",
        "name": "Night window",
        "time": "23:30",
        "mode": "full",
        "enabled": True,
    },
]

# 默认配置结构
DEFAULT_CONFIG = {
    "auth": {
        "password_salt": "",
        "password_hash": "",
        "session_ttl_hours": 168,
    },
    "scheduler": {
        "enabled": True,
        "schedules": DEFAULT_SCHEDULES,
    },
    "task_options": {
        "tasks": "",
        "skip_tasks": "",
        "mp_gap": 45,
        "action_gap": 1.5,
        "makeup_max_per_run": 0,
        "no_desktop": False,
        "activity_chat_fallback": True,
        "activity_force_chat": False,
        "run_timeout_minutes": 45,
        "keep_runs": 120,
    },
    "notify": {
        "policy": "fail",
        "pushplus_token": "",
        "bark_url": "",
        "wxpusher_app_token": "",
        "wxpusher_uid": "",
        "serverchan_sendkey": "",
        "wecom_webhook": "",
        "dingtalk_webhook": "",
        "dingtalk_secret": "",
    },
}

# 敏感配置字段名集合（接口返回前端时统一脱敏）
NOTIFY_SECRET_FIELDS = {
    "pushplus_token",
    "bark_url",
    "wxpusher_app_token",
    "wxpusher_uid",
    "serverchan_sendkey",
    "wecom_webhook",
    "dingtalk_webhook",
    "dingtalk_secret",
}

# 须为网络地址的推送字段集合（企业微信允许仅填密钥或完整地址，单独校验）
NOTIFY_STRICT_URL_FIELDS = {
    "bark_url": "Apple push URL (Bark)",
    "dingtalk_webhook": "DingTalk bot webhook URL",
}


def now_shanghai() -> datetime.datetime:
    """获取当前Beijing time对象。"""
    return datetime.datetime.now(TZ_SHANGHAI)


def now_str() -> str:
    """获取当前Beijing time字符串（精确到秒）。"""
    return now_shanghai().strftime("%Y-%m-%d %H:%M:%S")


def mask_phone(phone: str) -> str:
    """手机号或账号标识脱敏显示。"""
    text = str(phone or "").strip()
    if len(text) >= 7:
        return f"{text[:3]}****{text[-2:]}"
    if len(text) >= 4:
        return f"{text[:2]}**{text[-1:]}"
    return text or "Unknown account"


def mask_secret_preview(value: str) -> str:
    """把通知密钥脱敏为首尾可见的摘要，绝不返回原文。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) <= 8:
        return "*" * len(text)
    return f"{text[:4]}****{text[-4:]}"


def _safe_unix_ts(value) -> int:
    """安全将载荷时间字段转换为整数秒级时间戳，异常或溢出返回 0。"""
    if value is None or isinstance(value, bool):
        return 0
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(num) or num <= 0:
        return 0
    # 兼容误传毫秒级时间戳并防止超出平台 datetime 范围
    if num > 10**12:
        num = num / 1000.0
    if num > 32503680000:  # 公元 3000 年上限
        return 0
    return int(num)


def _format_ts_shanghai(ts: int) -> str:
    """安全将时间戳格式化为Beijing time，异常返回空字符串。"""
    if ts <= 0:
        return ""
    try:
        return datetime.datetime.fromtimestamp(ts, TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return ""


def _parse_int_in_range(raw, default: int, min_val: int, max_val: int, label: str) -> int:
    """严格校验整数范围（拒绝布尔值, 非有限数及非数字文本）。"""
    val = default if raw is None else raw
    if isinstance(val, bool):
        raise ValueError(f"{label} must be an integer")
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"{label} must be an integer")
        num = int(val)
    else:
        try:
            text = str(val).strip()
            if not text:
                raise ValueError("empty value")
            num = int(text)
        except (TypeError, ValueError):
            raise ValueError(f"{label} is invalid; enter an integer")
    if num < min_val or num > max_val:
        raise ValueError(f"{label} must be between {min_val} and {max_val}")
    return num


def _parse_float_in_range(raw, default: float, min_val: float, max_val: float, label: str) -> float:
    """严格校验浮点数范围（拒绝布尔值, 非数 NaN 与无穷大）。"""
    val = default if raw is None else raw
    if isinstance(val, bool):
        raise ValueError(f"{label} must be a valid number")
    try:
        num = float(val)
    except (TypeError, ValueError):
        raise ValueError(f"{label} is invalid; enter a number")
    if not math.isfinite(num):
        raise ValueError(f"{label} must be a valid number")
    if num < min_val or num > max_val:
        raise ValueError(f"{label} must be between {min_val:.1f} and {max_val:.1f}")
    return num


def _validate_http_url(url: str, label: str) -> None:
    """校验推送回调地址必须为合法的 http 或 https 地址。"""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"{label} is invalid; it must start with http:// or https:// and include a valid host")


def _validate_account_key(phone: str) -> str:
    """校验并清洗账号键名，阻断路径穿越与控制字符。"""
    key = str(phone or "").strip()
    if not key:
        raise ValueError("Account ID cannot be empty")
    if len(key) > 64:
        raise ValueError("Account ID must be at most 64 characters")
    if CONTROL_CHAR_RE.search(key) or "/" in key or "\\" in key or ".." in key:
        raise ValueError("Account ID contains invalid characters")
    return key


def decode_jwt_payload(token: str) -> dict:
    """本地解析令牌载荷（不验签，仅提取时间, 类型与签发域元数据）。"""
    tok = str(token or "").strip()
    if not tok or tok.count(".") != 2 or not tok.startswith("eyJ"):
        return {}
    try:
        seg = tok.split(".")[1]
        pad = "=" * ((4 - len(seg) % 4) % 4)
        raw = base64.urlsafe_b64decode(seg + pad)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def inspect_token_meta(token: str) -> dict:
    """提取单条令牌的安全元数据摘要（不含任何原文）。"""
    tok = str(token or "").strip()
    if not tok:
        return {
            "present": False,
            "valid_jwt": False,
            "typ": "",
            "iss": "",
            "user": "",
            "iat_str": "",
            "exp_ts": 0,
            "exp_str": "",
            "days_left": None,
            "expired": False,
        }
    is_jwt = bool(JWT_STRICT_RE.match(tok))
    payload = decode_jwt_payload(tok) if is_jwt else {}
    exp_ts = _safe_unix_ts(payload.get("exp"))
    iat_ts = _safe_unix_ts(payload.get("iat"))
    now_ts = int(time.time())
    iat_str = _format_ts_shanghai(iat_ts)
    exp_str = _format_ts_shanghai(exp_ts)
    days_left = None
    expired = False
    if exp_ts > 0:
        days_left = round((exp_ts - now_ts) / 86400.0, 1)
        expired = exp_ts <= now_ts
    return {
        "present": True,
        "valid_jwt": is_jwt and bool(payload),
        "typ": str(payload.get("typ") or ""),
        "iss": str(payload.get("iss") or ""),
        "user": str(payload.get("preferred_username") or ""),
        "iat_str": iat_str,
        "exp_ts": exp_ts,
        "exp_str": exp_str,
        "days_left": days_left,
        "expired": expired,
    }


def validate_credential_pair(access_token: str, refresh_token: str, region: str = "cn") -> list:
    """本地校验Access token与Refresh token结构，返回错误提示列表（为空代表通过）。"""
    errors = []
    at = str(access_token or "").strip()
    rt = str(refresh_token or "").strip()
    if not at and not rt:
        return ["Access token and refresh token cannot both be empty"]
    if region == "global":
        # Global令牌由官方 OAuth 流程下发且已在登录时经资料接口验证，
        # 这里只做基本完整性检查，避免误杀Global签发域与令牌类型。
        if not at:
            errors.append("Global access token cannot be empty")
        if not rt:
            errors.append("Global refresh token cannot be empty")
        if CONTROL_CHAR_RE.search(at) or CONTROL_CHAR_RE.search(rt):
            errors.append("Global token contains invalid characters")
        return errors
    payloads = {}
    for key_name, label, tok, expected_typ in (
        ("at", "Access token", at, "Bearer"),
        ("rt", "Refresh token", rt, "Offline"),
    ):
        if not tok:
            continue
        if "$wbEncrypted" in tok or '"envelope"' in tok:
            errors.append(f"{label} is a new-client encrypted envelope and cannot be imported directly")
            continue
        if not JWT_STRICT_RE.match(tok):
            errors.append(f"{label} has an invalid format (expected a standard three-part token without spaces or line breaks; length {len(tok)}）")
            continue
        payload = decode_jwt_payload(tok)
        if not payload:
            errors.append(f"{label} is corrupted; payload cannot be parsed")
            continue
        payloads[key_name] = payload
        typ = str(payload.get("typ") or "")
        iss = str(payload.get("iss") or "")
        if typ and typ != expected_typ:
            errors.append(f"{label} has an unexpected type (expected {expected_typ}, got {typ}); the two tokens may be swapped")
        if iss and iss not in ALLOWED_ISSUERS:
            errors.append(f"{label} issuer is not supported: {iss[:80]}")

    # 若同时提供Access token与Refresh token且两者都有用户主体标识，校验是否属于同一账号
    if "at" in payloads and "rt" in payloads:
        at_sub = str(payloads["at"].get("sub") or "").strip()
        rt_sub = str(payloads["rt"].get("sub") or "").strip()
        at_user = str(payloads["at"].get("preferred_username") or "").strip()
        rt_user = str(payloads["rt"].get("preferred_username") or "").strip()
        if at_sub and rt_sub and at_sub != rt_sub:
            errors.append("Access and refresh tokens belong to different subjects")
        elif at_user and rt_user and at_user != rt_user:
            errors.append("Access and refresh tokens belong to different accounts")
    return errors


def parse_credential_lines(raw_text: str) -> tuple:
    """解析多行导入文本，返回 (合法账号列表, 错误明细列表)。"""
    valid_items = []
    errors = []
    normalized = str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = AT_TOKEN_SEP_RE.sub("\n", normalized)
    for idx, line in enumerate(text.splitlines(), 1):
        item = line.strip().strip('"').strip("'").strip()
        if not item or item.startswith("#"):
            continue
        if "$wbEncrypted" in item or '"envelope"' in item:
            errors.append(f"第 {idx} 行是新版客户端加密信封，请使用SMS code登录获取明文凭据")
            continue
        # 兼容中文全角冒号误输入（仅在不影响载荷字符的前提下做分段辅助）
        if ":" not in item and "：" in item:
            item = item.replace("：", ":")
        parts = item.split(":", 2)
        phone, at, rt = "", "", ""
        if len(parts) == 3:
            phone, at, rt = parts[0].strip(), parts[1].strip(), parts[2].strip()
        elif len(parts) == 2:
            left, right = parts[0].strip(), parts[1].strip()
            if left.startswith("eyJ"):
                at, rt = left, right
                phone = str(decode_jwt_payload(at).get("preferred_username") or "").strip()
            else:
                phone = left
                right_meta = inspect_token_meta(right)
                if right_meta["typ"] == "Bearer":
                    at = right
                else:
                    rt = right
        else:
            meta = inspect_token_meta(item)
            if meta["typ"] == "Offline":
                rt = item
                phone = meta["user"]
            elif meta["typ"] == "Bearer" or item.startswith("eyJ"):
                at = item
                phone = meta["user"]
            else:
                errors.append(f"第 {idx} 行无法识别格式，请按「手机号:Access token:Refresh token」填写")
                continue
        if not phone:
            phone = str(decode_jwt_payload(at).get("preferred_username") or "").strip()
        if not phone:
            phone = str(decode_jwt_payload(rt).get("preferred_username") or "").strip()
        if not phone:
            errors.append(f"第 {idx} 行缺少手机号且无法从令牌反推，请补充「手机号:」前缀")
            continue
        try:
            phone = _validate_account_key(phone)
        except ValueError as exc:
            errors.append(f"第 {idx} 行：{exc}")
            continue
        pair_errors = validate_credential_pair(at, rt)
        if pair_errors:
            errors.append(f"第 {idx} 行（{mask_phone(phone)}）：{'；'.join(pair_errors)}")
            continue
        valid_items.append({"phone": phone, "access_token": at, "refresh_token": rt})
    return valid_items, errors


def _is_transient_replace_error(exc: OSError) -> bool:
    """判断文件替换异常是否为 Windows/类 Unix 短暂占用引起的瞬时错误。"""
    if isinstance(exc, PermissionError):
        return True
    err_no = getattr(exc, "errno", None)
    win_err = getattr(exc, "winerror", None)
    return err_no in (errno.EACCES, errno.EBUSY, errno.ETXTBSY) or win_err in (5, 32, 33)


def _replace_with_retry(src_path: str, dst_path: str, max_attempts: int = 6) -> None:
    """以有限短退避重试原子替换文件，规避瞬时文件占用引发的写入Failed。"""
    for attempt in range(max_attempts):
        try:
            os.replace(src_path, dst_path)
            return
        except OSError as exc:
            if attempt >= max_attempts - 1 or not _is_transient_replace_error(exc):
                raise
            time.sleep(0.02 * (attempt + 1))


def _atomic_write_json(path: Path, payload: dict, mode: int = 0o600) -> None:
    """以原子替换方式写入敏感配置文件，避免中断写入半截文件或瞬时占用Failed。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        try:
            os.fchmod(fd, mode)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as fp:
            fp.write(raw)
            fp.flush()
            os.fsync(fp.fileno())
        _replace_with_retry(tmp_name, str(path))
        try:
            os.chmod(str(path), mode)
        except OSError:
            pass
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _deep_merge(base: dict, override: dict) -> dict:
    """递归合并配置字典，保证新增默认字段向后兼容。"""
    merged = copy.deepcopy(base)
    if not isinstance(override, dict):
        return merged
    for key, val in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(val, dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


class PanelStore:
    """面板统一数据访问对象（线程安全，数据库连接自动回收）。"""

    def __init__(self, data_dir: str):
        self.data_dir = Path(data_dir).resolve()
        self.state_dir = self.data_dir / "state"
        self.config_path = self.data_dir / "config.json"
        self.vault_path = self.data_dir / "accounts_vault.json"
        self.db_path = self.data_dir / "panel.db"
        self._lock = threading.RLock()
        self._last_prune_monotonic = 0.0

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(self.data_dir), 0o700)
            os.chmod(str(self.state_dir), 0o700)
        except OSError:
            pass

        self._init_db()
        self.prune_expired_records(force=True)
        if not self.config_path.exists():
            _atomic_write_json(self.config_path, copy.deepcopy(DEFAULT_CONFIG), 0o600)
        if not self.vault_path.exists():
            _atomic_write_json(self.vault_path, {}, 0o600)
        self._renumber_global_remarks()

    @contextlib.contextmanager
    def _connect(self):
        """以受控上下文打开 SQLite 连接，Log out时必然提交或回滚并显式Close连接。"""
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=15000")
            conn.execute("PRAGMA foreign_keys=ON")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS runs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        trigger_type TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        target_account TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL,
                        started_at TEXT NOT NULL,
                        finished_at TEXT NOT NULL DEFAULT '',
                        duration_sec REAL NOT NULL DEFAULT 0,
                        exit_code INTEGER,
                        total_accounts INTEGER NOT NULL DEFAULT 0,
                        ok_accounts INTEGER NOT NULL DEFAULT 0,
                        fail_accounts INTEGER NOT NULL DEFAULT 0,
                        summary_json TEXT NOT NULL DEFAULT '{}',
                        log_text TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS sessions (
                        token_hash TEXT PRIMARY KEY,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        client_ip TEXT NOT NULL DEFAULT '',
                        user_agent TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS login_attempts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        client_ip TEXT NOT NULL,
                        attempted_at INTEGER NOT NULL,
                        success INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(id DESC);
                    CREATE INDEX IF NOT EXISTS idx_attempts_ip_time ON login_attempts(client_ip, attempted_at);
                    """
                )
            try:
                os.chmod(str(self.db_path), 0o600)
            except OSError:
                pass

    # ---------------- 配置读写 ----------------

    def load_config(self) -> dict:
        """读取完整面板配置（自动补齐缺失默认字段）。"""
        with self._lock:
            try:
                raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            except Exception:
                raw = {}
            return _deep_merge(DEFAULT_CONFIG, raw)

    def save_config(self, cfg: dict) -> dict:
        """保存完整面板配置并返回规范化Result。"""
        with self._lock:
            merged = _deep_merge(DEFAULT_CONFIG, cfg)
            _atomic_write_json(self.config_path, merged, 0o600)
            return merged

    def update_auth_password(self, salt_hex: str, hash_hex: str) -> None:
        """在内部互斥锁保护下原子Update admin password盐值与摘要。"""
        with self._lock:
            cfg = self.load_config()
            cfg["auth"]["password_salt"] = str(salt_hex)
            cfg["auth"]["password_hash"] = str(hash_hex)
            self.save_config(cfg)

    def get_public_config(self) -> dict:
        """返回面向前端展示的脱敏配置（隐藏密码哈希与通知密钥原文）。"""
        cfg = self.load_config()
        notify_raw = cfg.get("notify") or {}
        notify_view = {
            "policy": notify_raw.get("policy", "fail"),
            "configured_channels": [],
            "fields": {},
        }
        channel_checks = [
            ("pushplus", bool(notify_raw.get("pushplus_token"))),
            ("bark", bool(notify_raw.get("bark_url"))),
            ("wxpusher", bool(notify_raw.get("wxpusher_app_token") and notify_raw.get("wxpusher_uid"))),
            ("serverchan", bool(notify_raw.get("serverchan_sendkey"))),
            ("wecom", bool(notify_raw.get("wecom_webhook"))),
            ("dingtalk", bool(notify_raw.get("dingtalk_webhook"))),
        ]
        for ch_name, ok in channel_checks:
            if ok:
                notify_view["configured_channels"].append(ch_name)
        for field in NOTIFY_SECRET_FIELDS:
            val = str(notify_raw.get(field) or "")
            notify_view["fields"][field] = {
                "configured": bool(val),
                "preview": mask_secret_preview(val),
            }
        return {
            "scheduler": cfg.get("scheduler") or {},
            "task_options": cfg.get("task_options") or {},
            "notify": notify_view,
        }

    def update_scheduler_config(self, enabled: bool, schedules: list) -> dict:
        """校验并更新定时计划列表。"""
        time_re = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
        valid_modes = {"full", "query", "refresh", "sign_retry"}
        cleaned = []
        seen_ids = set()
        enabled_times = set()
        if not isinstance(schedules, list):
            raise ValueError("Schedule list format is invalid")
        if len(schedules) > 24:
            raise ValueError("At most 24 schedule slots are supported")
        for idx, item in enumerate(schedules):
            if not isinstance(item, dict):
                raise ValueError(f"第 {idx + 1} 条计划格式错误")
            t_str = str(item.get("time") or "").strip()
            if not time_re.match(t_str):
                raise ValueError(f"第 {idx + 1} 条时间格式无效（应为 24 小时制 HH:MM）：{t_str}")
            mode = str(item.get("mode") or "full").strip()
            if mode not in valid_modes:
                raise ValueError(f"不支持的Mode：{mode}")
            sid = CONTROL_CHAR_RE.sub("", str(item.get("id") or "").strip())[:48] or f"sch-{secrets.token_hex(4)}"
            if sid in seen_ids:
                sid = f"{sid}-{idx}"
            seen_ids.add(sid)
            name = CONTROL_CHAR_RE.sub("", str(item.get("name") or f"定时任务 {t_str}").strip())[:32] or f"定时任务 {t_str}"
            is_enabled = bool(item.get("enabled", True))
            if is_enabled:
                if t_str in enabled_times:
                    raise ValueError(f"存在重复的Enabled时间点（{t_str}），同一分钟仅支持配置一条Enabled计划")
                enabled_times.add(t_str)
            cleaned.append(
                {
                    "id": sid,
                    "name": name,
                    "time": t_str,
                    "mode": mode,
                    "enabled": is_enabled,
                }
            )
        cleaned.sort(key=lambda x: x["time"])
        with self._lock:
            cfg = self.load_config()
            cfg["scheduler"] = {
                "enabled": bool(enabled),
                "schedules": cleaned,
            }
            self.save_config(cfg)
            return cfg["scheduler"]

    def update_task_options(self, data: dict) -> dict:
        """校验并更新Check in任务运行参数。"""
        if not isinstance(data, dict):
            raise ValueError("任务参数格式无效")
        mp_gap = _parse_int_in_range(data.get("mp_gap"), 45, 5, 180, "小程序对话间隔（秒）")
        action_gap = _parse_float_in_range(data.get("action_gap"), 1.5, 1.0, 10.0, "写动作间隔（秒）")
        makeup_max = _parse_int_in_range(data.get("makeup_max_per_run"), 0, 0, 31, "单次补签上限")
        timeout_min = _parse_int_in_range(data.get("run_timeout_minutes"), 45, 5, 180, "单次超时时间（分钟）")
        keep_runs = _parse_int_in_range(data.get("keep_runs"), 120, 10, 1000, "历史Log保留条数")

        tasks = CONTROL_CHAR_RE.sub("", str(data.get("tasks") or "").strip())[:300]
        skip_tasks = CONTROL_CHAR_RE.sub("", str(data.get("skip_tasks") or "").strip())[:300]
        with self._lock:
            cfg = self.load_config()
            cfg["task_options"] = {
                "tasks": tasks,
                "skip_tasks": skip_tasks,
                "mp_gap": mp_gap,
                "action_gap": round(action_gap, 1),
                "makeup_max_per_run": makeup_max,
                "no_desktop": bool(data.get("no_desktop", False)),
                "activity_chat_fallback": bool(data.get("activity_chat_fallback", True)),
                "activity_force_chat": bool(data.get("activity_force_chat", False)),
                "run_timeout_minutes": timeout_min,
                "keep_runs": keep_runs,
            }
            self.save_config(cfg)
            return cfg["task_options"]

    def update_notify_config(self, data: dict) -> dict:
        """更新通知策略与渠道密钥（空字符串保留原值，传 clear_fields Clear指定渠道）。"""
        if not isinstance(data, dict):
            raise ValueError("通知配置格式无效")
        policy = str(data.get("policy") or "fail").strip()
        if policy not in {"fail", "always", "off"}:
            raise ValueError("通知策略只能为 fail / always / off")
        raw_clear = data.get("clear_fields")
        if raw_clear is None:
            clear_fields = set()
        elif isinstance(raw_clear, list):
            clear_fields = {str(x) for x in raw_clear}
        else:
            raise ValueError("Clear字段清单格式不正确")

        validated_updates = {}
        for field in NOTIFY_SECRET_FIELDS:
            if field in clear_fields:
                continue
            if field in data:
                val = str(data.get(field) or "").strip()
                if not val:
                    continue
                if CONTROL_CHAR_RE.search(val):
                    raise ValueError(f"通知配置项（{field}）包含非法换行或控制字符")
                if len(val) > 512:
                    raise ValueError(f"通知配置项（{field}）长度超限")
                if field in NOTIFY_STRICT_URL_FIELDS:
                    _validate_http_url(val, NOTIFY_STRICT_URL_FIELDS[field])
                elif field == "wecom_webhook" and ("://" in val or val.lower().startswith("http")):
                    _validate_http_url(val, "WeCom bot webhook URL")
                validated_updates[field] = val

        with self._lock:
            cfg = self.load_config()
            notify = cfg.get("notify") or {}
            notify["policy"] = policy
            for field in NOTIFY_SECRET_FIELDS:
                if field in clear_fields:
                    notify[field] = ""
                elif field in validated_updates:
                    notify[field] = validated_updates[field]
            cfg["notify"] = notify
            self.save_config(cfg)
        return self.get_public_config()["notify"]

    # ---------------- 账号令牌保险库 ----------------

    def load_vault(self) -> dict:
        """读取完整账号令牌保险库（仅后端内部使用）。"""
        with self._lock:
            try:
                raw = json.loads(self.vault_path.read_text(encoding="utf-8"))
                return raw if isinstance(raw, dict) else {}
            except Exception:
                return {}

    def save_vault(self, vault: dict) -> None:
        """原子写回账号令牌保险库。"""
        with self._lock:
            _atomic_write_json(self.vault_path, vault, 0o600)

    def _next_global_remark(self, vault: dict) -> str:
        used = set()
        for ent in vault.values():
            if not isinstance(ent, dict) or str(ent.get("region") or "") != "global":
                continue
            m = re.match(r"^Global (\d+)$", str(ent.get("remark") or ""))
            if m:
                used.add(int(m.group(1)))
        n = 1
        while n in used:
            n += 1
        return f"Global {n}"

    def _renumber_global_remarks(self) -> None:
        """给备注为空或同为 Global 的国际版账号按添加顺序编号，便于多账号区分。"""
        with self._lock:
            vault = self.load_vault()
            globals_sorted = [
                (k, v)
                for k, v in vault.items()
                if isinstance(v, dict) and str(v.get("region") or "") == "global"
            ]
            globals_sorted.sort(key=lambda kv: str(kv[1].get("added_at") or ""))
            changed = False
            for _k, ent in globals_sorted:
                if str(ent.get("remark") or "") in ("", "Global"):
                    ent["remark"] = self._next_global_remark(vault)
                    changed = True
            if changed:
                self.save_vault(vault)

    def upsert_account(
        self,
        phone: str,
        access_token: str,
        refresh_token: str,
        remark: str = "",
        enabled: bool = True,
        source: str = "sms",
        region: str = "cn",
        domain: str = "",
        uid: str = "",
        nickname: str = "",
        email: str = "",
        enterprise_id: str = "",
        uin: str = "",
        expires_at_ms: int = 0,
        refresh_expires_at_ms: int = 0,
    ) -> dict:
        """新增或更新单个账号凭据（保留历史统计字段，换发新凭据时自动清除旧失效状态）。"""
        key = _validate_account_key(phone)
        errors = validate_credential_pair(access_token, refresh_token, region=region)
        if errors:
            raise ValueError("；".join(errors))
        clean_at = str(access_token or "").strip()
        clean_rt = str(refresh_token or "").strip()
        clean_remark = CONTROL_CHAR_RE.sub("", str(remark or "").strip())[:40]
        with self._lock:
            vault = self.load_vault()
            old = vault.get(key) if isinstance(vault.get(key), dict) else {}
            now_min = now_shanghai().strftime("%Y-%m-%d %H:%M")

            # 若只更新了Access token而未提供Refresh token，且旧Refresh token与新Access token同属该账号，则保留旧Refresh token防丢失
            if old and not clean_rt and clean_at:
                old_rt = str(old.get("refresh_token") or "").strip()
                if old_rt and not validate_credential_pair(clean_at, old_rt):
                    clean_rt = old_rt

            # 检测凭据是否实质更新：一旦重新登录, 重导入或Renew换发新令牌，必须解除旧的失效告警状态
            creds_changed = bool(
                old
                and (
                    (clean_at and clean_at != str(old.get("access_token") or ""))
                    or (clean_rt and clean_rt != str(old.get("refresh_token") or ""))
                )
            )
            old_status = str(old.get("last_status") or "")
            if not old:
                next_status = "pending"
                next_message = "Just added; not run yet"
            elif creds_changed and old_status in ("auth_failed", "error"):
                next_status = "pending"
                next_message = "Credentials updated; waiting for next run"
            else:
                next_status = old_status or "pending"
                next_message = str(old.get("last_message") or "Just added; not run yet")

            if old:
                remark_out = (
                    clean_remark
                    if clean_remark not in ("", "Global")
                    else str(old.get("remark") or "")
                )
                if region == "global" and remark_out in ("", "Global"):
                    remark_out = self._next_global_remark(vault)
            elif region == "global" and clean_remark in ("", "Global"):
                remark_out = self._next_global_remark(vault)
            else:
                remark_out = clean_remark

            vault[key] = {
                "phone": key,
                "access_token": clean_at,
                "refresh_token": clean_rt,
                "region": region,
                "domain": str(domain or old.get("domain") or ""),
                "uid": str(uid or old.get("uid") or ""),
                "uin": str(uin or old.get("uin") or ""),
                "nickname": str(nickname or old.get("nickname") or ""),
                "email": str(email or old.get("email") or ""),
                "enterprise_id": str(enterprise_id or old.get("enterprise_id") or ""),
                "expires_at_ms": int(expires_at_ms or old.get("expires_at_ms") or 0),
                "refresh_expires_at_ms": int(refresh_expires_at_ms or old.get("refresh_expires_at_ms") or 0),
                "updated": now_min,
                "enabled": bool(enabled) if not old else bool(old.get("enabled", True)),
                "remark": remark_out,
                "source": source,
                "added_at": old.get("added_at") or now_str(),
                "last_status": next_status,
                "last_message": next_message,
                "last_run_at": old.get("last_run_at") or "",
                "last_summary": old.get("last_summary") or {},
            }
            self.save_vault(vault)
            return self._serialize_account_public(key, vault[key])

    def set_account_meta(self, phone: str, enabled=None, remark=None) -> dict:
        """修改账号Enabled状态或备注。"""
        key = str(phone or "").strip()
        with self._lock:
            vault = self.load_vault()
            if key not in vault:
                raise KeyError("Account does not exist")
            if enabled is not None:
                vault[key]["enabled"] = bool(enabled)
            if remark is not None:
                vault[key]["remark"] = CONTROL_CHAR_RE.sub("", str(remark).strip())[:40]
            self.save_vault(vault)
            return self._serialize_account_public(key, vault[key])

    def delete_account(self, phone: str) -> bool:
        """从保险库Delete指定账号。"""
        key = str(phone or "").strip()
        with self._lock:
            vault = self.load_vault()
            if key not in vault:
                return False
            del vault[key]
            self.save_vault(vault)
            return True

    def _serialize_account_public(self, key: str, ent: dict) -> dict:
        """构造前端可安全展示的账号摘要（绝不含任何令牌原文）。"""
        at_meta = inspect_token_meta(ent.get("access_token", ""))
        rt_meta = inspect_token_meta(ent.get("refresh_token", ""))
        health = "healthy"
        health_label = "Healthy"
        if not ent.get("enabled", True):
            health = "paused"
            health_label = "Paused"
        elif ent.get("last_status") == "auth_failed" or (
            at_meta["expired"] and (not rt_meta["present"] or rt_meta["expired"])
        ) or (not at_meta["present"] and rt_meta["expired"]):
            health = "expired"
            health_label = "Credential expired"
        elif rt_meta["present"] and rt_meta["expired"]:
            health = "expiring"
            health_label = "Refresh expired"
        elif rt_meta["present"] and rt_meta["days_left"] is not None and rt_meta["days_left"] <= 7:
            health = "expiring"
            health_label = "Expiring soon"
        elif at_meta["present"] and at_meta["days_left"] is not None and at_meta["days_left"] <= 5:
            health = "expiring"
            health_label = "Renewal due"

        region = str(ent.get("region") or "cn")
        refresh_expires_at_ms = int(ent.get("refresh_expires_at_ms") or 0)
        if region == "global" and ent.get("enabled", True) and ent.get("last_status") != "auth_failed":
            if refresh_expires_at_ms and refresh_expires_at_ms <= int(time.time() * 1000):
                health = "expired"
                health_label = "Credential expired"
        display_name = mask_phone(key)
        if region == "global":
            display_name = str(
                ent.get("email") or ent.get("nickname") or ent.get("remark")
                or ent.get("uid") or ent.get("uin") or key
            )

        return {
            "id": key,
            "region": region,
            "email": str(ent.get("email") or ""),
            "masked_phone": display_name,
            "remark": str(ent.get("remark") or ""),
            "enabled": bool(ent.get("enabled", True)),
            "source": str(ent.get("source") or "manual"),
            "updated": str(ent.get("updated") or ""),
            "added_at": str(ent.get("added_at") or ""),
            "health": health,
            "health_label": health_label,
            "last_status": str(ent.get("last_status") or "pending"),
            "last_message": str(ent.get("last_message") or ""),
            "last_run_at": str(ent.get("last_run_at") or ""),
            "last_summary": ent.get("last_summary") or {},
            "at_meta": {
                "present": at_meta["present"],
                "exp_str": at_meta["exp_str"],
                "days_left": at_meta["days_left"],
                "expired": at_meta["expired"],
                "iss": at_meta["iss"],
            },
            "rt_meta": {
                "present": rt_meta["present"],
                "exp_str": rt_meta["exp_str"],
                "days_left": rt_meta["days_left"],
                "expired": rt_meta["expired"],
            },
        }

    def list_accounts_public(self) -> list:
        """返回All账号的脱敏视图列表。"""
        vault = self.load_vault()
        return [self._serialize_account_public(k, v) for k, v in vault.items() if isinstance(v, dict)]

    def select_account_keys(self, target: str = "") -> list:
        """选出本次运行的账号键名：指定账号优先，否则AllEnabled账号。"""
        vault = self.load_vault()
        if target:
            return [target] if isinstance(vault.get(target), dict) else []
        return [k for k, v in vault.items() if isinstance(v, dict) and v.get("enabled", True)]

    def get_account_private(self, key: str):
        """读取单个账号的完整凭据（仅后端内部使用）。"""
        vault = self.load_vault()
        ent = vault.get(str(key or ""))
        return dict(ent) if isinstance(ent, dict) else None

    def apply_intl_result(self, key: str, result: dict) -> None:
        """把Global一轮运行Result与轮换令牌回写进保险库。"""
        with self._lock:
            vault = self.load_vault()
            ent = vault.get(str(key or ""))
            if not isinstance(ent, dict):
                return
            tokens = result.get("tokens") if isinstance(result, dict) else None
            if isinstance(tokens, dict):
                cand_at = str(tokens.get("access_token") or ent.get("access_token") or "")
                cand_rt = str(tokens.get("refresh_token") or ent.get("refresh_token") or "")
                if not validate_credential_pair(cand_at, cand_rt, region="global"):
                    ent["access_token"] = cand_at
                    ent["refresh_token"] = cand_rt
                    if tokens.get("expires_at_ms"):
                        ent["expires_at_ms"] = int(tokens["expires_at_ms"])
                    if tokens.get("domain"):
                        ent["domain"] = str(tokens["domain"])
                    for field in ("uid", "uin", "nickname", "email", "enterprise_id"):
                        if tokens.get(field):
                            ent[field] = str(tokens[field])
                    ent["updated"] = now_shanghai().strftime("%Y-%m-%d %H:%M")
            ent["last_run_at"] = now_str()
            ent["last_status"] = str(result.get("status") or "error")
            ent["last_message"] = str(result.get("message") or "")
            if result.get("summary"):
                merged = dict(ent.get("last_summary") or {})
                merged.update(result["summary"])
                ent["last_summary"] = merged
            vault[str(key)] = ent
            self.save_vault(vault)

    def export_magpie_accounts(self) -> dict:
        """导出 Magpie「导入登录 JSON」兼容的 workbuddy-accounts 批量格式。"""
        vault = self.load_vault()
        accounts = []
        for _key, ent in vault.items():
            if not isinstance(ent, dict) or str(ent.get("region") or "") != "global":
                continue
            uid = str(ent.get("uid") or "").strip()
            access = str(ent.get("access_token") or "").strip()
            if not uid or not access:
                continue
            entry = {
                "uid": uid,
                "nickname": str(ent.get("email") or ent.get("nickname") or uid),
                "enterpriseId": str(ent.get("enterprise_id") or ""),
                "accessToken": access,
                "refreshToken": str(ent.get("refresh_token") or ""),
                "expiresAt": int(ent.get("expires_at_ms") or 0),
                "domain": str(ent.get("domain") or "www.workbuddy.ai"),
            }
            if int(ent.get("refresh_expires_at_ms") or 0) > 0:
                entry["refreshExpiresAt"] = int(ent["refresh_expires_at_ms"])
            if ent.get("email"):
                entry["email"] = str(ent["email"])
            accounts.append(entry)
        return {"format": "workbuddy-accounts", "version": 1, "accounts": accounts}

    def update_account_identity(self, key: str, tokens: dict) -> None:
        """回写Refresh后的令牌与账号标识，不改变运行状态。"""
        if not isinstance(tokens, dict):
            return
        with self._lock:
            vault = self.load_vault()
            ent = vault.get(str(key or ""))
            if not isinstance(ent, dict):
                return
            cand_at = str(tokens.get("access_token") or ent.get("access_token") or "")
            cand_rt = str(tokens.get("refresh_token") or ent.get("refresh_token") or "")
            if validate_credential_pair(cand_at, cand_rt, region="global"):
                return
            ent["access_token"] = cand_at
            ent["refresh_token"] = cand_rt
            if tokens.get("expires_at_ms"):
                ent["expires_at_ms"] = int(tokens["expires_at_ms"])
            if tokens.get("domain"):
                ent["domain"] = str(tokens["domain"])
            for field in ("uid", "uin", "nickname", "email", "enterprise_id"):
                if tokens.get(field):
                    ent[field] = str(tokens[field])
            ent["updated"] = now_shanghai().strftime("%Y-%m-%d %H:%M")
            vault[str(key)] = ent
            self.save_vault(vault)

    def prepare_engine_state(self, target_phone: str = "") -> list:
        """在执行Check in前，把本次要运行的账号同步到引擎隔离状态目录。"""
        with self._lock:
            vault = self.load_vault()
            selected_keys = []
            engine_store = {}
            for key, ent in vault.items():
                if not isinstance(ent, dict):
                    continue
                if target_phone:
                    if key != target_phone:
                        continue
                else:
                    if not ent.get("enabled", True):
                        continue
                selected_keys.append(key)
                row = {
                    "refresh_token": str(ent.get("refresh_token") or ""),
                    "access_token": str(ent.get("access_token") or ""),
                }
                if ent.get("updated"):
                    row["updated"] = str(ent["updated"])
                engine_store[key] = row

            refresh_file = self.state_dir / "wb_refresh_tokens.json"
            token_txt = self.state_dir / "WORKBUDDY_ACCESS_TOKEN.txt"
            _atomic_write_json(refresh_file, engine_store, 0o600)
            try:
                if token_txt.exists():
                    token_txt.unlink()
            except OSError:
                pass
            return selected_keys

    def sync_back_from_engine_state(self, selected_keys: list, account_results: dict) -> None:
        """执行结束后，把引擎轮换产生的新令牌（经合法性校验）与本次运行摘要安全回写进保险库。"""
        with self._lock:
            vault = self.load_vault()
            refresh_file = self.state_dir / "wb_refresh_tokens.json"
            engine_store = {}
            if refresh_file.exists():
                try:
                    raw = json.loads(refresh_file.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        engine_store = raw
                except Exception:
                    engine_store = {}

            changed = False
            run_time = now_str()
            for key in selected_keys:
                if key not in vault or not isinstance(vault[key], dict):
                    continue
                eng = engine_store.get(key)
                if isinstance(eng, dict):
                    new_rt = str(eng.get("refresh_token") or "").strip()
                    new_at = str(eng.get("access_token") or "").strip()
                    cand_at = new_at or str(vault[key].get("access_token") or "")
                    cand_rt = new_rt or str(vault[key].get("refresh_token") or "")
                    # 仅在轮换出的凭据通过结构校验时回写，防止损坏文件覆盖有效凭据
                    if (new_at or new_rt) and not validate_credential_pair(cand_at, cand_rt):
                        if new_rt and new_rt != vault[key].get("refresh_token"):
                            vault[key]["refresh_token"] = new_rt
                            changed = True
                        if new_at and new_at != vault[key].get("access_token"):
                            vault[key]["access_token"] = new_at
                            changed = True
                        if eng.get("updated") and eng.get("updated") != vault[key].get("updated"):
                            vault[key]["updated"] = str(eng["updated"])
                            changed = True

                res = account_results.get(key)
                if isinstance(res, dict):
                    vault[key]["last_run_at"] = run_time
                    vault[key]["last_status"] = res.get("status", "ok")
                    vault[key]["last_message"] = res.get("message", "")
                    if res.get("summary"):
                        merged_summary = dict(vault[key].get("last_summary") or {})
                        merged_summary.update(res["summary"])
                        vault[key]["last_summary"] = merged_summary
                    changed = True

            if changed:
                self.save_vault(vault)

    # ---------------- 运行历史记录 ----------------

    def create_run(self, trigger_type: str, mode: str, target_account: str, total_accounts: int) -> int:
        """创建一条新的运行记录并返回记录ID。"""
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO runs(trigger_type, mode, target_account, status, started_at, total_accounts)
                    VALUES (?, ?, ?, 'running', ?, ?)
                    """,
                    (trigger_type, mode, target_account, now_str(), int(total_accounts)),
                )
                return int(cur.lastrowid)

    def finish_run(
        self,
        run_id: int,
        status: str,
        duration_sec: float,
        exit_code: int,
        ok_accounts: int,
        fail_accounts: int,
        summary_dict: dict,
        log_text: str,
    ) -> None:
        """写入运行终态, 统计Result与脱敏Log，并按配置清理过旧记录。"""
        keep_runs = int(self.load_config().get("task_options", {}).get("keep_runs", 120))
        safe_log = str(log_text or "")
        if len(safe_log) > MAX_STORED_LOG_CHARS:
            head_len = MAX_STORED_LOG_CHARS // 4
            tail_len = MAX_STORED_LOG_CHARS - head_len - 80
            safe_log = (
                safe_log[:head_len]
                + "\n...[Log超出容量上限，中间Partial已省略]...\n"
                + safe_log[-tail_len:]
            )
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE runs
                    SET status=?, finished_at=?, duration_sec=?, exit_code=?,
                        ok_accounts=?, fail_accounts=?, summary_json=?, log_text=?
                    WHERE id=?
                    """,
                    (
                        status,
                        now_str(),
                        round(float(duration_sec), 2),
                        int(exit_code) if exit_code is not None else None,
                        int(ok_accounts),
                        int(fail_accounts),
                        json.dumps(summary_dict or {}, ensure_ascii=False),
                        safe_log,
                        int(run_id),
                    ),
                )
                conn.execute(
                    """
                    DELETE FROM runs
                    WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)
                    """,
                    (max(10, keep_runs),),
                )

    def mark_stale_runs_interrupted(self) -> int:
        """服务重启时把异常遗留的Running记录标记为已中断。"""
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE runs
                    SET status='cancelled', finished_at=?, log_text=log_text || ?
                    WHERE status='running'
                    """,
                    (now_str(), "\n[面板提示] 服务重启，上一次未结束的任务已自动标记为中断。\n"),
                )
                return int(cur.rowcount)

    def list_runs(self, limit: int = 30) -> list:
        """查询最近运行记录列表（不含大段Log正文）。"""
        limit = max(1, min(int(limit), 200))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, trigger_type, mode, target_account, status,
                       started_at, finished_at, duration_sec, exit_code,
                       total_accounts, ok_accounts, fail_accounts, summary_json
                FROM runs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["target_masked"] = mask_phone(item["target_account"]) if item["target_account"] else "AllEnabled账号"
            try:
                item["summary"] = json.loads(item.pop("summary_json") or "{}")
            except Exception:
                item["summary"] = {}
            out.append(item)
        return out

    def get_run_detail(self, run_id: int):
        """查询单条运行记录详情（包含完整脱敏Log）。"""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id=?", (int(run_id),)).fetchone()
        if not row:
            return None
        item = dict(row)
        item["target_masked"] = mask_phone(item["target_account"]) if item["target_account"] else "AllEnabled账号"
        try:
            item["summary"] = json.loads(item.pop("summary_json") or "{}")
        except Exception:
            item["summary"] = {}
        return item

    def delete_run(self, run_id: int) -> str:
        """Delete单条已完成的运行记录，返回 deleted / running / not_found。"""
        rid = int(run_id)
        with self._lock:
            with self._connect() as conn:
                row = conn.execute("SELECT status FROM runs WHERE id=?", (rid,)).fetchone()
                if not row:
                    return "not_found"
                if str(row["status"]) == "running":
                    return "running"
                conn.execute("DELETE FROM runs WHERE id=? AND status!='running'", (rid,))
            return "deleted"

    def clear_finished_runs(self, active_run_id=None) -> tuple:
        """ClearAll已完成的运行历史，严格保留Running记录，返回 (Delete条数, 保留的Running条数)。"""
        with self._lock:
            with self._connect() as conn:
                if active_run_id is not None:
                    cur = conn.execute(
                        "DELETE FROM runs WHERE status!='running' AND id!=?",
                        (int(active_run_id),),
                    )
                    kept_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM runs WHERE status='running' OR id=?",
                        (int(active_run_id),),
                    ).fetchone()
                else:
                    cur = conn.execute("DELETE FROM runs WHERE status!='running'")
                    kept_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM runs WHERE status='running'"
                    ).fetchone()
                deleted = int(cur.rowcount or 0)
                kept_running = int(kept_row["cnt"] if kept_row else 0)
                if deleted > 0:
                    try:
                        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                    except sqlite3.Error:
                        pass
            return deleted, kept_running

    def get_daily_trend(self, days: int = 7, now_dt: datetime.datetime = None) -> list:
        """按Beijing time统计近 N 天每日的Success/Partial/Failed/Stop执行次数（按日期升序）。"""
        span = max(1, min(int(days), 30))
        base_dt = now_dt.astimezone(TZ_SHANGHAI) if (now_dt and now_dt.tzinfo) else (now_dt or now_shanghai())
        today = base_dt.date()
        date_list = [today - datetime.timedelta(days=offset) for offset in range(span - 1, -1, -1)]
        start_str = date_list[0].strftime("%Y-%m-%d 00:00:00")
        buckets = {
            d.strftime("%Y-%m-%d"): {
                "date": d.strftime("%Y-%m-%d"),
                "label": d.strftime("%m-%d"),
                "success": 0,
                "partial": 0,
                "failed": 0,
                "cancelled": 0,
                "total": 0,
            }
            for d in date_list
        }
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT substr(started_at, 1, 10) AS day, status, COUNT(*) AS cnt
                FROM runs
                WHERE started_at >= ? AND status IN ('success', 'partial', 'failed', 'cancelled')
                GROUP BY day, status
                """,
                (start_str,),
            ).fetchall()
        for row in rows:
            day_key = str(row["day"] or "")
            status = str(row["status"] or "")
            cnt = int(row["cnt"] or 0)
            bucket = buckets.get(day_key)
            if bucket is not None and status in ("success", "partial", "failed", "cancelled"):
                bucket[status] += cnt
                bucket["total"] += cnt
        return [buckets[d.strftime("%Y-%m-%d")] for d in date_list]

    def get_disk_usage_kb(self) -> float:
        """统计数据目录占用总大小（千字节，容忍遍历期间并发Delete的临时文件）。"""
        total_bytes = 0
        try:
            for root, _dirs, files in os.walk(str(self.data_dir)):
                for name in files:
                    try:
                        total_bytes += os.path.getsize(os.path.join(root, name))
                    except OSError:
                        continue
        except OSError:
            pass
        return round(total_bytes / 1024.0, 1)

    def get_storage_diagnostics(self) -> dict:
        """返回脱敏的数据库完整性, 记录数与磁盘占用指标。"""
        self.prune_expired_records(force=False)
        now_ts = int(time.time())
        integrity = "unknown"
        total_runs = 0
        active_sessions = 0
        with self._connect() as conn:
            try:
                chk_row = conn.execute("PRAGMA quick_check(1)").fetchone()
                integrity = str(chk_row[0]) if chk_row else "unknown"
            except sqlite3.Error as exc:
                integrity = f"error:{str(exc)[:60]}"
            r_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM runs").fetchone()
            total_runs = int(r_cnt["cnt"] if r_cnt else 0)
            s_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at > ?", (now_ts,)).fetchone()
            active_sessions = int(s_cnt["cnt"] if s_cnt else 0)
        return {
            "disk_usage_kb": self.get_disk_usage_kb(),
            "db_integrity": integrity,
            "total_runs": total_runs,
            "active_sessions": active_sessions,
        }

    # ---------------- 会话与防爆破存储 ----------------

    def prune_expired_records(self, force: bool = False) -> tuple:
        """清理过期会话与超过 24 小时的历史登录尝试记录（支持节流避免高频写锁）。"""
        now_mono = time.monotonic()
        with self._lock:
            if not force and (now_mono - self._last_prune_monotonic) < 600.0:
                return 0, 0
            now_ts = int(time.time())
            with self._connect() as conn:
                c1 = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_ts,))
                c2 = conn.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (now_ts - 86400,))
            self._last_prune_monotonic = now_mono
            return int(c1.rowcount or 0), int(c2.rowcount or 0)

    def create_session(self, token_hash: str, ttl_seconds: int, client_ip: str, user_agent: str) -> None:
        now_ts = int(time.time())
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_ts,))
                conn.execute(
                    """
                    INSERT OR REPLACE INTO sessions(token_hash, created_at, expires_at, client_ip, user_agent)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (token_hash, now_ts, now_ts + int(ttl_seconds), client_ip[:64], user_agent[:180]),
                )

    def verify_session(self, token_hash: str) -> bool:
        now_ts = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT expires_at FROM sessions WHERE token_hash=?",
                (token_hash,),
            ).fetchone()
        if not row:
            return False
        if int(row["expires_at"]) <= now_ts:
            # 命中已过期会话时立即惰性清理，避免僵尸会话长期滞留
            self.delete_session(token_hash)
            return False
        return True

    def delete_session(self, token_hash: str) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def clear_all_sessions(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions")

    def record_login_attempt(self, client_ip: str, success: bool) -> None:
        now_ts = int(time.time())
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (now_ts - 86400,))
                conn.execute(
                    "INSERT INTO login_attempts(client_ip, attempted_at, success) VALUES (?, ?, ?)",
                    (client_ip[:64], now_ts, 1 if success else 0),
                )

    def count_recent_failures(self, client_ip: str, window_seconds: int = 300) -> int:
        """统计时间窗口内自最近一次Success登录以来的连续Failed次数。"""
        self.prune_expired_records(force=False)
        cutoff = int(time.time()) - int(window_seconds)
        ip_key = client_ip[:64]
        with self._connect() as conn:
            last_ok = conn.execute(
                """
                SELECT MAX(id) AS max_id FROM login_attempts
                WHERE client_ip=? AND attempted_at>=? AND success=1
                """,
                (ip_key, cutoff),
            ).fetchone()
            last_ok_id = int(last_ok["max_id"] or 0) if last_ok else 0
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM login_attempts
                WHERE client_ip=? AND attempted_at>=? AND success=0 AND id>?
                """,
                (ip_key, cutoff, last_ok_id),
            ).fetchone()
        return int(row["cnt"] if row else 0)
