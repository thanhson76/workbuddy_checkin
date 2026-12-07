# -*- coding: utf-8 -*-
"""WorkBuddy Auto Check-in Panel HTTP 服务端与命令行入口。"""

import argparse
import json
import mimetypes
import os
import signal
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import PANEL_VERSION
from .auth import AuthManager, verify_password
from . import intl_client
from .login_client import login_with_sms, send_sms_code, verify_and_refresh_token
from .runner import RunManager, send_direct_test_notification
from .scheduler import ScheduleManager
from .storage import PanelStore, decode_jwt_payload, now_str, parse_credential_lines

MAX_BODY_BYTES = 1024 * 512  # 单次请求体上限 512 KB
REQUEST_SOCKET_TIMEOUT = 30.0  # 防止慢速连接长期占用工作线程
DEFAULT_TRUSTED_PROXIES = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}

# 严格本地零外链内容安全策略（兼容内联样式与本地静态资源）
STATIC_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _load_trusted_proxies() -> set:
    """加载可信反向代理来源地址集合（默认仅信任本机环回地址）。"""
    proxies = set(DEFAULT_TRUSTED_PROXIES)
    extra = os.environ.get("WBPANEL_TRUSTED_PROXIES", "").strip()
    if extra:
        for item in extra.split(","):
            clean = item.strip()
            if clean:
                proxies.add(clean)
    return proxies


def _read_process_rss_mb() -> float:
    """读取当前面板进程常驻内存占用（兆字节，兼容不支持的平台）。"""
    try:
        status_file = Path("/proc/self/status")
        if status_file.exists():
            for line in status_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return round(kb / 1024.0, 1)
    except Exception:
        pass
    return 0.0


def _parse_single_account_id(path: str, prefix: str, suffix: str = "") -> str:
    """从单段账号路由中安全解析账号标识，禁止empty value与多级路径。"""
    if not path.startswith(prefix):
        return ""
    if suffix:
        if not path.endswith(suffix):
            return ""
        raw_seg = path[len(prefix):-len(suffix)]
    else:
        raw_seg = path[len(prefix):]
    if not raw_seg or "/" in raw_seg:
        return ""
    decoded = urllib.parse.unquote(raw_seg).strip()
    if not decoded or "/" in decoded or "\\" in decoded or ".." in decoded:
        return ""
    return decoded


def _parse_query_int(query: dict, key: str, default: int, min_val: int, max_val: int, label: str) -> tuple:
    """安全解析查询参数整数，返回 (整数值, 错误信息)。"""
    raw_list = query.get(key)
    if not raw_list:
        return default, ""
    raw = str(raw_list[0]).strip()
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default, f"Parameter {label} is invalid; expected an integer"
    return max(min_val, min(val, max_val)), ""


class PanelApp:
    """面板应用容器，统一持有存储, 认证, 执行器与调度器实例。"""

    def __init__(self, data_dir: str, engine_dir: str, static_dir: str = ""):
        self.started_monotonic = time.monotonic()
        self.store = PanelStore(data_dir)
        self.store.mark_stale_runs_interrupted()
        self.auth = AuthManager(self.store)
        self.runner = RunManager(self.store, engine_dir)
        self.scheduler = ScheduleManager(self.store, self.runner)
        self.static_dir = Path(static_dir).resolve() if static_dir else (Path(__file__).resolve().parent / "static")
        self.trusted_proxies = _load_trusted_proxies()

    def uptime_seconds(self) -> int:
        return int(time.monotonic() - self.started_monotonic)


def make_handler(app: PanelApp):
    """构造绑定到指定 PanelApp 的请求处理器类。"""

    class PanelRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            try:
                self.request.settimeout(REQUEST_SOCKET_TIMEOUT)
            except OSError:
                pass

        def handle_one_request(self):
            self._body_consumed = False
            try:
                return super().handle_one_request()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
                self.close_connection = True
            except Exception:
                self.close_connection = True

        def log_message(self, format_str, *args):
            # 静默常规访问Log，仅保留关键输出减少磁盘噪音
            return

        def _peer_ip(self) -> str:
            if self.client_address and len(self.client_address) >= 1:
                return str(self.client_address[0] or "unknown").strip()
            return "unknown"

        def _is_trusted_proxy(self) -> bool:
            return self._peer_ip() in app.trusted_proxies

        def _client_ip(self) -> str:
            """仅当对端属于可信反代时采信转发头，阻断客户端伪造来源绕过防爆破。"""
            peer = self._peer_ip()
            if self._is_trusted_proxy():
                real = self.headers.get("X-Real-IP", "").strip()
                fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
                candidate = real or fwd
                if candidate:
                    return candidate[:64]
            return peer[:64]

        def _is_https(self) -> bool:
            if not self._is_trusted_proxy():
                return False
            proto = self.headers.get("X-Forwarded-Proto", "").strip().lower()
            return proto == "https"

        def _safe_content_length(self) -> tuple:
            """安全解析 Content-Length，返回 (字节数, 是否合法)。"""
            raw = self.headers.get("Content-Length")
            if raw is None or raw == "":
                return 0, True
            try:
                val = int(raw.strip())
                return (val, val >= 0)
            except ValueError:
                return -1, False

        def _send_bytes(
            self,
            status: int,
            payload: bytes,
            content_type: str,
            extra_headers: list = None,
            no_store: bool = False,
            with_csp: bool = False,
        ) -> None:
            # 提前拦截, 存在未读完请求体或请求头畸形时主动Close长连接，防止 HTTP/1.1 复用流错位
            length, length_valid = self._safe_content_length()
            has_chunked = "chunked" in str(self.headers.get("Transfer-Encoding") or "").lower()
            has_unread_body = (
                not length_valid
                or has_chunked
                or (length > 0 and not getattr(self, "_body_consumed", False))
            )
            if has_unread_body:
                self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            if has_unread_body:
                self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if with_csp:
                self.send_header("Content-Security-Policy", STATIC_CSP_POLICY)
            if no_store:
                self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for key, val in extra_headers:
                    self.send_header(key, val)
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    self.close_connection = True

        def _send_json(self, status: int, data: dict, extra_headers: list = None) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send_bytes(
                status,
                raw,
                "application/json; charset=utf-8",
                extra_headers=extra_headers,
                no_store=True,
                with_csp=False,
            )

        def _read_json_body(self) -> tuple:
            """读取并校验 JSON 对象请求体，返回 (对象或None, 错误消息, 状态码)。"""
            if "chunked" in str(self.headers.get("Transfer-Encoding") or "").lower():
                return None, "Chunked requests are not supported; provide a content length", HTTPStatus.LENGTH_REQUIRED
            length, valid = self._safe_content_length()
            if not valid:
                return None, "Invalid content length", HTTPStatus.BAD_REQUEST
            if length > MAX_BODY_BYTES:
                return None, "Request body too large", HTTPStatus.REQUEST_ENTITY_TOO_LARGE
            if length == 0:
                self._body_consumed = True
                return {}, "", HTTPStatus.OK
            raw = self.rfile.read(length)
            self._body_consumed = True
            if len(raw) < length:
                return None, "Incomplete request body", HTTPStatus.BAD_REQUEST
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                return None, "Request body is not valid data", HTTPStatus.BAD_REQUEST
            if not isinstance(parsed, dict):
                return None, "Request body root must be an object", HTTPStatus.BAD_REQUEST
            return parsed, "", HTTPStatus.OK

        def _require_auth(self, require_csrf: bool = False) -> bool:
            cookie_hdr = self.headers.get("Cookie", "")
            if not app.auth.is_authenticated(cookie_hdr):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "Not signed in or session expired; sign in again"})
                return False
            if require_csrf:
                hdr = self.headers.get("X-Requested-With", "").strip().lower()
                if hdr != "fetch":
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Missing security header; request blocked"})
                    return False
            return True

        def _serve_static(self, rel_path: str) -> None:
            decoded = urllib.parse.unquote(str(rel_path or ""))
            if "\x00" in decoded or "\\" in decoded:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid file path"})
                return
            clean = decoded.lstrip("/") or "index.html"
            if ".." in Path(clean).parts or clean.startswith("/"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid file path"})
                return
            file_path = (app.static_dir / clean).resolve()
            if not file_path.is_relative_to(app.static_dir) or not file_path.is_file():
                # 前端单页兜底返回首页
                file_path = (app.static_dir / "index.html").resolve()
                if not file_path.is_relative_to(app.static_dir) or not file_path.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Page resource not found"})
                    return
            mime, _ = mimetypes.guess_type(str(file_path))
            ctype = mime or "application/octet-stream"
            if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
                ctype = f"{ctype}; charset=utf-8"
            is_html = file_path.suffix.lower() in (".html", ".htm")
            self._send_bytes(
                HTTPStatus.OK,
                file_path.read_bytes(),
                ctype,
                no_store=(file_path.name == "index.html"),
                with_csp=is_html,
            )

        def _dispatch_safe(self, handler_fn) -> None:
            """统一拦截未预期异常，避免泄漏内部堆栈并保障响应完整。"""
            try:
                handler_fn()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True
            except Exception:
                self.close_connection = True
                try:
                    self._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"ok": False, "message": "Internal server error; try again later"},
                    )
                except Exception:
                    pass

        # ---------------- 路由分发 ----------------

        def do_HEAD(self):
            self._dispatch_safe(self._handle_get)

        def do_GET(self):
            self._dispatch_safe(self._handle_get)

        def do_POST(self):
            self._dispatch_safe(self._handle_post)

        def do_PUT(self):
            self._dispatch_safe(self._handle_put)

        def do_PATCH(self):
            self._dispatch_safe(self._handle_patch)

        def do_DELETE(self):
            self._dispatch_safe(self._handle_delete)

        def _handle_get(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "service": "workbuddy-checkin-panel",
                        "version": PANEL_VERSION,
                        "uptime_sec": app.uptime_seconds(),
                    },
                )
                return

            if path == "/api/auth/status":
                authed = app.auth.is_authenticated(self.headers.get("Cookie", ""))
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "authenticated": authed,
                        "initialized": app.auth.is_initialized(),
                        "version": PANEL_VERSION,
                    },
                )
                return

            if not path.startswith("/api/"):
                self._serve_static(path)
                return

            if not self._require_auth(require_csrf=False):
                return

            if path == "/api/overview":
                accounts = app.store.list_accounts_public()
                runs = app.store.list_runs(limit=15)
                healthy_cnt = sum(1 for a in accounts if a["health"] == "healthy")
                expiring_cnt = sum(1 for a in accounts if a["health"] == "expiring")
                expired_cnt = sum(1 for a in accounts if a["health"] == "expired")
                paused_cnt = sum(1 for a in accounts if a["health"] == "paused")
                enabled_cnt = sum(1 for a in accounts if a["enabled"])
                pub_cfg = app.store.get_public_config()
                sch_info = app.scheduler.get_next_run_info()
                sch_info["schedules"] = (pub_cfg.get("scheduler") or {}).get("schedules") or []
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "version": PANEL_VERSION,
                        "uptime_sec": app.uptime_seconds(),
                        "rss_mb": _read_process_rss_mb(),
                        "disk_usage_kb": app.store.get_disk_usage_kb(),
                        "stats": {
                            "total_accounts": len(accounts),
                            "enabled_accounts": enabled_cnt,
                            "healthy_accounts": healthy_cnt,
                            "expiring_accounts": expiring_cnt,
                            "expired_accounts": expired_cnt,
                            "paused_accounts": paused_cnt,
                        },
                        "accounts": accounts,
                        "active_run": app.runner.get_active_state(),
                        "scheduler": sch_info,
                        "recent_runs": runs,
                        "daily_trend": app.store.get_daily_trend(days=7),
                        "engine": app.runner.get_engine_info(),
                        "notify_configured": pub_cfg["notify"]["configured_channels"],
                    },
                )
                return

            if path == "/api/diagnostics":
                accounts = app.store.list_accounts_public()
                pub_cfg = app.store.get_public_config()
                sch_cfg = pub_cfg.get("scheduler") or {}
                schedules = sch_cfg.get("schedules") or []
                sch_next = app.scheduler.get_next_run_info()
                trend = app.store.get_daily_trend(days=7)
                t_success = sum(d["success"] for d in trend)
                t_partial = sum(d["partial"] for d in trend)
                t_failed = sum(d["failed"] for d in trend)
                t_cancelled = sum(d["cancelled"] for d in trend)
                t_total = sum(d["total"] for d in trend)
                success_rate = round((t_success * 100.0) / t_total, 1) if t_total > 0 else 0.0
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "generated_at": now_str(),
                        "service": {
                            "name": "workbuddy-checkin-panel",
                            "version": PANEL_VERSION,
                            "uptime_sec": app.uptime_seconds(),
                            "rss_mb": _read_process_rss_mb(),
                            "python_version": sys.version.split()[0],
                            "platform": sys.platform,
                        },
                        "storage": app.store.get_storage_diagnostics(),
                        "engine": app.runner.get_engine_info(),
                        "scheduler": {
                            "enabled": bool(sch_cfg.get("enabled", True)),
                            "schedule_count": len(schedules),
                            "enabled_schedule_count": sum(1 for x in schedules if x.get("enabled", True)),
                            "schedules": schedules,
                            "next_run": sch_next.get("next_run"),
                        },
                        "accounts": {
                            "total": len(accounts),
                            "enabled": sum(1 for a in accounts if a["enabled"]),
                            "health_distribution": {
                                "healthy": sum(1 for a in accounts if a["health"] == "healthy"),
                                "expiring": sum(1 for a in accounts if a["health"] == "expiring"),
                                "expired": sum(1 for a in accounts if a["health"] == "expired"),
                                "paused": sum(1 for a in accounts if a["health"] == "paused"),
                            },
                        },
                        "runs_7d": {
                            "total": t_total,
                            "success": t_success,
                            "partial": t_partial,
                            "failed": t_failed,
                            "cancelled": t_cancelled,
                            "success_rate": success_rate,
                            "daily_trend": trend,
                        },
                        "notify": {
                            "policy": pub_cfg["notify"]["policy"],
                            "configured_channels": pub_cfg["notify"]["configured_channels"],
                        },
                        "active_run": app.runner.get_active_state(),
                    },
                )
                return

            if path == "/api/accounts":
                self._send_json(HTTPStatus.OK, {"ok": True, "accounts": app.store.list_accounts_public()})
                return

            if path == "/api/accounts/export.json":
                self._send_json(
                    HTTPStatus.OK,
                    app.store.export_magpie_accounts(),
                    extra_headers=[("Content-Disposition", 'attachment; filename="workbuddy-accounts.json"')],
                )
                return

            if path == "/api/runs":
                limit, qerr = _parse_query_int(query, "limit", 30, 1, 200, "limit")
                if qerr:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": qerr})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "active_run": app.runner.get_active_state(),
                        "runs": app.store.list_runs(limit=limit),
                    },
                )
                return

            if path.startswith("/api/runs/"):
                tail = path[len("/api/runs/"):].strip("/")
                parts = tail.split("/")
                if not parts[0].isdigit():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid run ID"})
                    return
                run_id = int(parts[0])
                if len(parts) == 1:
                    detail = app.store.get_run_detail(run_id)
                    if not detail:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Run record not found"})
                        return
                    self._send_json(HTTPStatus.OK, {"ok": True, "run": detail})
                    return
                if len(parts) == 2 and parts[1] == "live":
                    offset, qerr = _parse_query_int(query, "offset", 0, 0, 10**9, "log offset")
                    if qerr:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": qerr})
                        return
                    data = app.runner.get_live_slice(run_id, offset=offset)
                    if data.get("not_found"):
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Run record not found"})
                        return
                    self._send_json(HTTPStatus.OK, {"ok": True, **data})
                    return
                if len(parts) == 2 and parts[1] == "export":
                    exported = app.runner.get_export_log(run_id)
                    if not exported:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Run record not found"})
                        return
                    filename, text_body = exported
                    self._send_bytes(
                        HTTPStatus.OK,
                        text_body.encode("utf-8"),
                        "text/plain; charset=utf-8",
                        extra_headers=[("Content-Disposition", f'attachment; filename="{filename}"')],
                        no_store=True,
                        with_csp=False,
                    )
                    return

            if path == "/api/config":
                self._send_json(HTTPStatus.OK, {"ok": True, "config": app.store.get_public_config()})
                return

            if path == "/api/engine/info":
                self._send_json(HTTPStatus.OK, {"ok": True, "engine": app.runner.get_engine_info()})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "API endpoint not found"})

        def _handle_post(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/api/auth/login":
                body, err, code = self._read_json_body()
                if err:
                    self._send_json(code, {"ok": False, "message": err})
                    return
                ok, result, login_code = app.auth.login(
                    password=str(body.get("password") or ""),
                    client_ip=self._client_ip(),
                    user_agent=self.headers.get("User-Agent", ""),
                )
                if not ok:
                    self._send_json(login_code, {"ok": False, "message": result})
                    return
                cookie_val = app.auth.build_set_cookie_header(result, is_https=self._is_https())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "Signed in"},
                    extra_headers=[("Set-Cookie", cookie_val)],
                )
                return

            if not self._require_auth(require_csrf=True):
                return

            body, err, code = self._read_json_body()
            if err:
                self._send_json(code, {"ok": False, "message": err})
                return

            if path == "/api/auth/logout":
                app.auth.logout(self.headers.get("Cookie", ""))
                clear_hdr = app.auth.build_clear_cookie_header(is_https=self._is_https())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "Signed out safely"},
                    extra_headers=[("Set-Cookie", clear_hdr)],
                )
                return

            if path == "/api/auth/logout-all":
                app.store.clear_all_sessions()
                clear_hdr = app.auth.build_clear_cookie_header(is_https=self._is_https())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "All online sessions signed out"},
                    extra_headers=[("Set-Cookie", clear_hdr)],
                )
                return

            if path == "/api/auth/password":
                old_pwd = str(body.get("old_password") or "")
                new_pwd = str(body.get("new_password") or "")
                auth_cfg = app.store.load_config().get("auth") or {}
                if not verify_password(old_pwd, auth_cfg.get("password_salt", ""), auth_cfg.get("password_hash", "")):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Current password is incorrect"})
                    return
                try:
                    app.auth.set_password(new_pwd, clear_sessions=True)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                clear_hdr = app.auth.build_clear_cookie_header(is_https=self._is_https())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "Password changed; sign in with the new password"},
                    extra_headers=[("Set-Cookie", clear_hdr)],
                )
                return

            if path == "/api/accounts/intl/start":
                try:
                    started = intl_client.oauth_start()
                except intl_client.IntlError as exc:
                    self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "message": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, **started})
                return

            if path == "/api/accounts/intl/poll":
                polled = intl_client.oauth_poll(str(body.get("login_id") or ""))
                if not polled.get("done"):
                    self._send_json(HTTPStatus.OK, {"ok": True, "done": False})
                    return
                if polled.get("error"):
                    self._send_json(HTTPStatus.OK, {"ok": True, "done": True, "error": polled["error"]})
                    return
                acct = polled.get("account") or {}
                label = str(body.get("label") or "").strip()[:80]
                if not acct.get("email") and "@" in label and "." in label.split("@")[-1]:
                    acct["email"] = label
                key = str(acct.get("uid") or "")
                if not key:
                    payload = decode_jwt_payload(str(acct.get("access_token") or ""))
                    key = str(payload.get("sub") or payload.get("preferred_username") or "")
                if not key:
                    key = str(acct.get("email") or "")
                if not key:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "done": True, "message": "Signed in but the account ID could not be identified; try again"},
                    )
                    return
                try:
                    acc = app.store.upsert_account(
                        phone=key,
                        access_token=str(acct.get("access_token") or ""),
                        refresh_token=str(acct.get("refresh_token") or ""),
                        remark=str(acct.get("email") or acct.get("nickname") or ""),
                        enabled=True,
                        source="oauth",
                        region="global",
                        domain=str(acct.get("domain") or ""),
                        uid=str(acct.get("uid") or ""),
                        uin=str(acct.get("uin") or ""),
                        nickname=str(acct.get("nickname") or ""),
                        email=str(acct.get("email") or ""),
                        enterprise_id=str(acct.get("enterprise_id") or ""),
                        expires_at_ms=int(acct.get("expires_at_ms") or 0),
                        refresh_expires_at_ms=int(acct.get("refresh_expires_at_ms") or 0),
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "done": True, "message": str(exc)})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "done": True, "message": "Global account signed in and saved", "account": acc},
                )
                return

            if path == "/api/accounts/sms/send":
                res = send_sms_code(str(body.get("phone") or ""))
                status = HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return

            if path == "/api/accounts/sms/login":
                phone = str(body.get("phone") or "").strip()
                sms_code = str(body.get("sms_code") or "").strip()
                remark = str(body.get("remark") or "").strip()
                verify_ref = bool(body.get("verify_refresh", False))
                res = login_with_sms(phone, sms_code, verify_refresh=verify_ref)
                if not res["ok"]:
                    self._send_json(HTTPStatus.BAD_REQUEST, res)
                    return
                try:
                    acc = app.store.upsert_account(
                        phone=res["phone"],
                        access_token=res["access_token"],
                        refresh_token=res["refresh_token"],
                        remark=remark,
                        enabled=True,
                        source="sms",
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "Account signed in and saved", "account": acc})
                return

            if path == "/api/accounts/import":
                raw_text = str(body.get("raw_text") or "")
                remark = str(body.get("remark") or "").strip()
                valid_items, errors = parse_credential_lines(raw_text)
                if not valid_items:
                    msg = "No valid credentials parsed" if not errors else "；".join(errors[:3])
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": msg, "errors": errors})
                    return
                saved = []
                for item in valid_items:
                    try:
                        acc = app.store.upsert_account(
                            phone=item["phone"],
                            access_token=item["access_token"],
                            refresh_token=item["refresh_token"],
                            remark=remark if len(valid_items) == 1 else "",
                            enabled=True,
                            source="import",
                        )
                        saved.append(acc)
                    except ValueError as exc:
                        errors.append(str(exc))
                if not saved:
                    msg = "；".join(errors[:3]) if errors else "No accounts imported"
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": msg, "errors": errors})
                    return
                msg = f"Imported {len(saved)} accounts"
                if errors:
                    msg += f"; {len(errors)} lines blocked"
                self._send_json(HTTPStatus.OK, {"ok": True, "message": msg, "imported": saved, "errors": errors})
                return

            if path.startswith("/api/accounts/") and path.endswith("/refresh"):
                account_id = _parse_single_account_id(path, "/api/accounts/", "/refresh")
                if not account_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid account ID"})
                    return
                vault = app.store.load_vault()
                ent = vault.get(account_id)
                if not ent:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Account does not exist"})
                    return
                ref = verify_and_refresh_token(ent.get("refresh_token", ""), ent.get("access_token", ""))
                if not ref["ok"]:
                    self._send_json(HTTPStatus.BAD_REQUEST, ref)
                    return
                try:
                    acc = app.store.upsert_account(
                        phone=account_id,
                        access_token=ref["access_token"],
                        refresh_token=ref["refresh_token"],
                        remark=ent.get("remark", ""),
                        enabled=ent.get("enabled", True),
                        source=ent.get("source", "sms"),
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "Account token refreshed and saved", "account": acc})
                return

            if path == "/api/runs/start":
                mode = str(body.get("mode") or "full").strip()
                target = str(body.get("target_account") or "").strip()
                ok, payload, run_code = app.runner.start_run(trigger_type="manual", mode=mode, target_account=target)
                self._send_json(run_code, {"ok": ok, **payload})
                return

            if path == "/api/runs/stop":
                ok, payload, stop_code = app.runner.stop_current_run()
                self._send_json(stop_code, {"ok": ok, **payload})
                return

            if path == "/api/runs/clear":
                active_id = app.runner.get_active_run_id()
                deleted, kept_running = app.store.clear_finished_runs(active_run_id=active_id)
                if deleted == 0 and kept_running > 0:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "ok": False,
                            "deleted": 0,
                            "kept_running": kept_running,
                            "message": "Only a running task exists; running records cannot be deleted",
                        },
                    )
                    return
                if kept_running > 0:
                    msg = f"Cleared {deleted} completed records (protected {kept_running} running records)"
                elif deleted > 0:
                    msg = f"Cleared {deleted} history records"
                else:
                    msg = "No history to clear"
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "deleted": deleted, "kept_running": kept_running, "message": msg},
                )
                return

            if path == "/api/notify/test":
                notify_cfg = app.store.load_config().get("notify") or {}
                res = send_direct_test_notification(notify_cfg)
                self._send_json(HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST, res)
                return

            if path == "/api/engine/check-update":
                res = app.runner.check_upstream_update()
                self._send_json(HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_GATEWAY, res)
                return

            if path == "/api/engine/update":
                res = app.runner.update_upstream_engine()
                self._send_json(HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST, res)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "API endpoint not found"})

        def _handle_put(self):
            if not self._require_auth(require_csrf=True):
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            body, err, code = self._read_json_body()
            if err:
                self._send_json(code, {"ok": False, "message": err})
                return
            try:
                if path == "/api/config/scheduler":
                    enabled_raw = body.get("enabled", True)
                    if not isinstance(enabled_raw, bool):
                        raise ValueError("Scheduler enabled field must be a boolean")
                    res = app.store.update_scheduler_config(
                        enabled=enabled_raw,
                        schedules=body.get("schedules", []),
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "message": "Schedule saved and applied",
                            "scheduler": res,
                            "next_info": app.scheduler.get_next_run_info(),
                        },
                    )
                    return
                if path == "/api/config/task-options":
                    res = app.store.update_task_options(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "Policy saved", "task_options": res})
                    return
                if path == "/api/config/notify":
                    res = app.store.update_notify_config(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "Notification settings saved", "notify": res})
                    return
            except (ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "API endpoint not found"})

        def _handle_patch(self):
            if not self._require_auth(require_csrf=True):
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            body, err, code = self._read_json_body()
            if err:
                self._send_json(code, {"ok": False, "message": err})
                return
            if path.startswith("/api/accounts/"):
                account_id = _parse_single_account_id(path, "/api/accounts/")
                if not account_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid account ID"})
                    return
                enabled_val = None
                if "enabled" in body:
                    if not isinstance(body.get("enabled"), bool):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Enabled field must be a boolean"})
                        return
                    enabled_val = body.get("enabled")
                remark_val = body.get("remark") if "remark" in body else None
                try:
                    acc = app.store.set_account_meta(
                        account_id,
                        enabled=enabled_val,
                        remark=remark_val,
                    )
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Account does not exist"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "Account settings updated", "account": acc})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "API endpoint not found"})

        def _handle_delete(self):
            if not self._require_auth(require_csrf=True):
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            if path.startswith("/api/accounts/"):
                account_id = _parse_single_account_id(path, "/api/accounts/")
                if not account_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid account ID"})
                    return
                removed = app.store.delete_account(account_id)
                if not removed:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Account does not exist"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "账号已Delete"})
                return
            if path.startswith("/api/runs/"):
                tail = path[len("/api/runs/"):].strip("/")
                if not tail or "/" in tail or not tail.isdigit():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid run ID"})
                    return
                run_id = int(tail)
                if app.runner.is_run_active(run_id):
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"ok": False, "message": "该任务正在Running，严禁DeleteRunning记录"},
                    )
                    return
                outcome = app.store.delete_run(run_id)
                if outcome == "running":
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"ok": False, "message": "该任务正在Running，严禁DeleteRunning记录"},
                    )
                    return
                if outcome == "not_found":
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Run record not found"})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "deleted": 1, "run_id": run_id, "message": f"运行记录 #{run_id} 已Delete"},
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "API endpoint not found"})

    return PanelRequestHandler


def create_server(app: PanelApp, host: str, port: int) -> ThreadingHTTPServer:
    """创建多线程面板服务器实例。"""
    server = ThreadingHTTPServer((host, int(port)), make_handler(app))
    server.daemon_threads = True
    return server


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="WorkBuddy Auto Check-in Panel服务")
    base_dir = Path(__file__).resolve().parent.parent
    parser.add_argument("--host", default=os.environ.get("WBPANEL_HOST", "127.0.0.1"), help="监听地址")
    parser.add_argument("--port", type=int, default=int(os.environ.get("WBPANEL_PORT", "8765")), help="监听端口")
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("WBPANEL_DATA_DIR", str(base_dir / "data")),
        help="数据与令牌保险库存放目录",
    )
    parser.add_argument(
        "--engine-dir",
        default=os.environ.get("WBPANEL_ENGINE_DIR", str(base_dir / "engine")),
        help="Upstream check-in engine目录",
    )
    parser.add_argument("--init-password", default="", help="仅初始化或覆盖Admin password后Log out")
    parser.add_argument("--init-if-empty", action="store_true", help="仅在尚未设置密码时生成初始密码并输出")
    args = parser.parse_args(argv)

    app = PanelApp(data_dir=args.data_dir, engine_dir=args.engine_dir)

    if args.init_password:
        try:
            app.auth.set_password(args.init_password, clear_sessions=True)
            print("Admin password已更新。")
            return 0
        except ValueError as exc:
            print(f"设置密码Failed：{exc}")
            return 1

    if args.init_if_empty:
        created, pwd = app.auth.ensure_initial_password()
        if created:
            print(f"INITIAL_PASSWORD={pwd}")
        else:
            print("ALREADY_INITIALIZED")
        return 0

    created, pwd = app.auth.ensure_initial_password()
    if created:
        print(f"首次启动已自动生成随机Admin password：{pwd}")

    app.scheduler.start()

    def _backfill_identities():
        time.sleep(3)
        try:
            keys = app.store.select_account_keys()
        except Exception:
            return
        for key in keys:
            try:
                acct = app.store.get_account_private(key)
                if not acct or acct.get("region") != "global" or acct.get("email"):
                    continue
                tokens = intl_client.refresh_identity(acct)
                app.store.update_account_identity(key, tokens)
                print(
                    f"[identity] account {key} -> {tokens.get('email') or tokens.get('nickname') or 'unknown'}",
                    flush=True,
                )
            except Exception as exc:
                print(f"[identity] account {key} refresh failed: {type(exc).__name__}", flush=True)

    threading.Thread(target=_backfill_identities, daemon=True).start()
    server = create_server(app, args.host, args.port)
    print(f"WorkBuddy 自动Check in面板 v{PANEL_VERSION} started：http://{args.host}:{args.port}")

    def _handle_stop(signum, _frame):
        print(f"收到停止信号（{signum}），正在安全Close面板服务...")
        app.scheduler._stop_event.set()
        # server.shutdown() 必须在非 serve_forever 线程调用，否则在信号处理器内会死锁
        threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)
    except Exception:
        pass

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        app.scheduler.stop()
        app.runner.shutdown(timeout=5.0)
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
