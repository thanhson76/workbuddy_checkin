# -*- coding: utf-8 -*-
"""内置轻量定时调度器：固定按北京时间触发，无第三方调度依赖，支持精准倒计时查询。"""

import datetime
import threading

from .runner import RunManager
from .storage import PanelStore, TZ_SHANGHAI, now_shanghai


def _normalize_shanghai_dt(current_dt: datetime.datetime = None) -> datetime.datetime:
    """规范化任意时间对象为北京时间（无时区视为东八区，其他时区自动换算）。"""
    if current_dt is None:
        return now_shanghai()
    if current_dt.tzinfo is None:
        return current_dt.replace(tzinfo=TZ_SHANGHAI)
    return current_dt.astimezone(TZ_SHANGHAI)


class ScheduleManager:
    """后台常驻定时触发器。"""

    def __init__(self, store: PanelStore, runner: RunManager):
        self.store = store
        self.runner = runner
        self._stop_event = threading.Event()
        self._thread = None
        self._last_fired = {}
        self._lock = threading.Lock()

    def start(self) -> None:
        """启动后台调度守护线程。"""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True, name="wb-scheduler")
            self._thread.start()

    def stop(self) -> None:
        """通知后台调度线程退出。"""
        self._stop_event.set()
        with self._lock:
            th = self._thread
        if th is not None:
            th.join(timeout=3)

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.tick_once()
            except Exception:
                pass
            self._stop_event.wait(10.0)

    def _prune_last_fired_locked(self, today_prefix: str, active_ids: set) -> None:
        """定期清理过期或已被删除计划的触发记录，防止字典常驻内存缓慢增长。"""
        if len(self._last_fired) <= 32:
            return
        stale = [
            sid
            for sid, mk in self._last_fired.items()
            if (not str(mk).startswith(today_prefix)) or (sid not in active_ids)
        ]
        for sid in stale:
            self._last_fired.pop(sid, None)

    def tick_once(self, current_dt: datetime.datetime = None) -> list:
        """检查当前分钟是否命中定时计划，返回本次触发的任务编号列表（便于单元测试）。"""
        now_dt = _normalize_shanghai_dt(current_dt)
        cfg = self.store.load_config().get("scheduler") or {}
        if not cfg.get("enabled", True):
            return []

        hm = now_dt.strftime("%H:%M")
        minute_key = now_dt.strftime("%Y-%m-%d %H:%M")
        today_prefix = now_dt.strftime("%Y-%m-%d ")
        schedules = cfg.get("schedules") or []
        active_ids = {str(item.get("id") or str(item.get("time") or "").strip()) for item in schedules if isinstance(item, dict)}
        triggered = []

        with self._lock:
            self._prune_last_fired_locked(today_prefix, active_ids)

        for item in schedules:
            if not isinstance(item, dict) or not item.get("enabled", True):
                continue
            if str(item.get("time") or "").strip() != hm:
                continue
            sid = str(item.get("id") or hm)
            with self._lock:
                if self._last_fired.get(sid) == minute_key:
                    continue
            mode = str(item.get("mode") or "full")
            ok, payload, status_code = self.runner.start_run(trigger_type="schedule", mode=mode, target_account="")
            if ok:
                with self._lock:
                    self._last_fired[sid] = minute_key
                triggered.append(payload["run_id"])
                # 每分钟至多触发一次任务，避免同分钟重叠计划争抢锁
                break
            # 若因 409 正在执行其他任务而暂未能触发，不记为已触发，允许本分钟空闲后补触发；
            # 若因无账号等非临时错误（400/500）失败，则本分钟不再重复空转。
            if status_code != 409:
                with self._lock:
                    self._last_fired[sid] = minute_key
            break

        return triggered

    def get_next_run_info(self, current_dt: datetime.datetime = None) -> dict:
        """计算下一次即将触发的定时计划及其倒计时秒数。"""
        now_dt = _normalize_shanghai_dt(current_dt)
        cfg = self.store.load_config().get("scheduler") or {}
        if not cfg.get("enabled", True):
            return {"enabled": False, "next_run": None}

        candidates = []
        for item in cfg.get("schedules") or []:
            if not isinstance(item, dict) or not item.get("enabled", True):
                continue
            t_str = str(item.get("time") or "").strip()
            parts = t_str.split(":")
            if len(parts) != 2:
                continue
            try:
                hh, mm = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            if not (0 <= hh <= 23 and 0 <= mm <= 59):
                continue
            target = now_dt.replace(hour=hh, minute=mm, second=0, microsecond=0)
            if target <= now_dt:
                target = target + datetime.timedelta(days=1)
            delta_sec = int((target - now_dt).total_seconds())
            candidates.append(
                (
                    delta_sec,
                    {
                        "id": item.get("id", ""),
                        "name": item.get("name", t_str),
                        "time": t_str,
                        "mode": item.get("mode", "full"),
                        "next_at": target.astimezone(TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M"),
                        "in_seconds": delta_sec,
                    },
                )
            )

        if not candidates:
            return {"enabled": True, "next_run": None}
        candidates.sort(key=lambda x: x[0])
        return {"enabled": True, "next_run": candidates[0][1]}
