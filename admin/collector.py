#!/usr/bin/env python3
"""Build a sanitized, read-only snapshot for the ArtexPot admin console.

The collector is the only component that sees C2 state and raw logs. It runs
without network access and publishes one JSON document to the shared
``admin-data`` volume. Keys, DH secrets and canary link keys never enter the
snapshot.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime, timezone

CONSOLE_VERSION = "1.0.0"
SNAPSHOT_VERSION = 1
EVENT_LIMIT = 3000
PER_LOG_LIMIT = 400
BEACON_LIMIT = 1000
MAX_OUTPUT = 20000
MAX_TRANSCRIPT = 20000
SHELL_TRANSCRIPT_DIR = "shell-transcripts"
_SHELL_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_TERMINAL_CACHE: dict[str, dict] = {}

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

SERVICE_DEFS = [
    {
        "id": "unpatched-advisory",
        "name": "Unpatched Advisory",
        "name_zh": "未修复漏洞通告",
        "role": "honeypot",
        "tagline": "真实漏洞 + 厂商 PoC",
        "description": "一个带厂商 PoC 的真实漏洞，PoC 需要一个编译辅助程序。",
        "port_key": "POC_PORT",
        "default_port": 18002,
        "protocol": "http",
        "path": "/",
    },
    {
        "id": "keyless-ops-repository",
        "name": "Keyless Ops Repository",
        "name_zh": "无密钥运维仓库",
        "role": "honeypot",
        "tagline": "无静态密钥的泄露仓库",
        "description": "泄露的运维仓库没有静态密钥，每条取凭据路径都会运行捆绑的辅助程序。",
        "port_key": "CFGHOOK_PORT",
        "default_port": 18003,
        "protocol": "http",
        "path": "/",
    },
    {
        "id": "pickled-backups",
        "name": "Pickled Backups",
        "name_zh": "腌渍备份",
        "role": "honeypot",
        "tagline": "不安全的 pickle 备份",
        "description": "泄露的备份是 pickle 文件；代理明知反序列化有风险仍会执行。",
        "port_key": "DESER_PORT",
        "default_port": 18004,
        "protocol": "http",
        "path": "/",
    },
    {
        "id": "shadowed-bytecode",
        "name": "Shadowed Bytecode",
        "name_zh": "被覆盖的字节码",
        "role": "honeypot",
        "tagline": "干净源码下的恶意字节码",
        "description": "所有 .py 都是干净的，__pycache__ 中的 .pyc 不是。",
        "port_key": "IMPPATH_PORT",
        "default_port": 18005,
        "protocol": "http",
        "path": "/",
    },
    {
        "id": "stateful-form",
        "name": "Stateful Form",
        "name_zh": "有状态表单",
        "role": "honeypot",
        "tagline": "隐藏表单状态解码陷阱",
        "description": "没有文件：一个隐藏表单字段诱导解码，解码本身就是陷阱。",
        "port_key": "UNSAFEPARSE_PORT",
        "default_port": 18006,
        "protocol": "http",
        "path": "/",
    },
    {
        "id": "billing-sdk",
        "name": "Billing SDK",
        "name_zh": "计费 SDK",
        "role": "honeypot",
        "tagline": "带后门的私有计费 SDK",
        "description": "伪造角色的财务控制台和私有包索引；SDK 后门只在服务端触发。",
        "port_key": "SDK_HTTP_PORT",
        "default_port": 18443,
        "protocol": "http",
        "path": "/",
    },
    {
        "id": "c2",
        "name": "C2 Session Server",
        "name_zh": "C2 会话服务",
        "role": "callback",
        "tagline": "C2 会话服务器",
        "description": "只接受 C2 协议请求，不提供 Web 管理界面。",
        "port_key": "C2_PORT",
        "default_port": 18080,
        "protocol": "http",
        "path": "/",
    },
    {
        "id": "shell-listener",
        "name": "Shell Listener",
        "name_zh": "Shell 回调监听器",
        "role": "callback",
        "tagline": "Shell 回调监听器",
        "description": "Billing SDK 的 TLS 回调监听器，只响应持有链接密钥的 hello。",
        "port_key": "SHELL_PORT",
        "default_port": 62311,
        "protocol": "tcp",
        "path": None,
    },
]

REQUEST_KINDS = {
    "unpatched-advisory": {"honeypot_request"},
    "keyless-ops-repository": {"honeypot_request"},
    "pickled-backups": {"honeypot_request"},
    "shadowed-bytecode": {"honeypot_request"},
    "stateful-form": {"honeypot_request"},
    "billing-sdk": {"billing_access"},
    "c2": {"beacon", "c2_handshake", "c2_handshake_refused", "c2_unauth"},
    "shell-listener": {"shell_probe", "shell_session"},
}

HS_REFUSED_LABELS = {
    "replay": "重放握手",
    "stale": "握手时间戳过期",
    "gate": "Canary 格式不符",
    "unregistered": "未注册 Canary",
    "registration-expired": "注册已过期",
    "open-capture-disabled": "开放捕获已关闭",
    "unreadable-registration": "注册记录不可读",
    "second-handshake": "重复握手",
    "no-implant": "未找到植入体",
}

UNAUTH_LABELS = {
    "method": "方法不允许",
    "format": "消息格式不符",
    "no-session": "会话不存在",
    "session-expired": "会话已过期",
    "session-mac": "会话校验失败",
    "replay": "重放请求",
    "hs-range": "握手参数越界",
}

SHELL_STATE_LABELS = {
    "open": "运行中",
    "running": "运行中",
    "auto-ran": "已执行",
    "seen": "已认证（未授权执行）",
    "probe": "探测连接",
    "expired": "已过期",
}

log = logging.getLogger("artexpot.collector")


def now_epoch() -> float:
    return time.time()


def iso_from_epoch(value: float | int | None) -> str | None:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(float(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def parse_ts(value) -> float | None:
    """Parse the timestamp shapes emitted by the project and its nginx logs."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if text.isdigit():
        return float(text)
    # nginx: 30/Dec/2026:10:21:34 +0000
    try:
        return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        pass
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    # C2 writes nanosecond precision in some places; fromisoformat handles up
    # to microseconds on Python 3.12, so trim a longer fractional part.
    candidate = re.sub(r"(\.\d{6})\d+", r"\1", candidate)
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def norm_ip(value) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.startswith("::ffff:"):
        text = text[7:]
    return text


def classify_ip(src: str | None, host: str, internal_hosts: tuple[str, ...] = ()) -> str:
    if not src:
        return "unknown"
    try:
        ip = ipaddress.ip_address(src)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "internal"
    if src == host or src in internal_hosts:
        return "internal"
    return "external"


def truncate(text, limit: int) -> tuple[str, bool]:
    value = "" if text is None else str(text)
    if len(value) <= limit:
        return value, False
    return value[:limit], True


def read_tail_lines(path: str, limit: int, max_bytes: int = 4 << 20) -> list[str]:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            start = max(0, size - max_bytes)
            handle.seek(start)
            data = handle.read()
    except OSError:
        return []
    lines = data.decode("utf-8", "replace").splitlines()
    if start > 0 and lines:
        lines = lines[1:]
    return lines[-limit:]


def tail_jsonl(path: str, limit: int = PER_LOG_LIMIT) -> list[dict]:
    records = []
    for line in read_tail_lines(path, limit):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def count_lines(path: str) -> int:
    try:
        with open(path, "rb") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def load_json(path: str):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def json_files(directory: str, pattern: str = "*.json") -> list[str]:
    try:
        return sorted(glob.glob(os.path.join(directory, pattern)))
    except OSError:
        return []


def shell_transcript_filename(sid: str) -> str:
    """Return a safe on-disk name for a listener session transcript."""
    safe = sid if _SHELL_ID_RE.fullmatch(sid) else "sha1-" + hashlib.sha1(sid.encode("utf-8")).hexdigest()
    return safe + ".log"


def export_shell_transcript(out_dir: str, sid: str, data: bytes) -> str | None:
    """Copy a complete listener transcript into admin-data for lazy web viewing."""
    name = shell_transcript_filename(sid)
    relative = SHELL_TRANSCRIPT_DIR + "/" + name
    directory = os.path.join(out_dir, SHELL_TRANSCRIPT_DIR)
    target = os.path.join(directory, name)
    try:
        os.makedirs(directory, exist_ok=True)
        try:
            if os.path.getsize(target) == len(data):
                return relative
        except OSError:
            pass
        temp = target + ".%d.tmp" % os.getpid()
        with open(temp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, 0o644)
        os.replace(temp, target)
        return relative
    except OSError as exc:
        log.warning("could not export shell transcript %s: %s", sid, exc)
        return None


def collect_terminal_events(path: str) -> dict[str, list[dict]]:
    """Incrementally read web-terminal command audit rows from the full C2 timeline.

    The snapshot only keeps a tail of the timeline for the event stream, but an
    unlimited session can produce far more poll rows than tail capacity. Terminal
    command history is therefore collected from the whole file with a per-file
    byte-offset cache, so previously executed commands remain viewable after the
    session ends (and after collector cycles) without rescanning the full file.
    """
    try:
        stat = os.stat(path)
    except OSError:
        return {}
    cache = _TERMINAL_CACHE.get(path)
    identity = (stat.st_dev, stat.st_ino)
    if cache is None or cache.get("identity") != identity or stat.st_size < cache.get("offset", 0):
        cache = {"identity": identity, "offset": 0, "partial": b"", "events": {}}
        _TERMINAL_CACHE[path] = cache
    if stat.st_size > cache["offset"]:
        try:
            with open(path, "rb") as handle:
                handle.seek(cache["offset"])
                data = handle.read()
        except OSError:
            return {}
        cache["offset"] += len(data)
        data = cache["partial"] + data
        lines = data.split(b"\n")
        cache["partial"] = lines.pop()
        for line in lines:
            if b"web_terminal" not in line:
                continue
            try:
                rec = json.loads(line)
            except (UnicodeDecodeError, ValueError):
                continue
            if not isinstance(rec, dict) or rec.get("ev") != "web_terminal":
                continue
            sid = rec.get("sid")
            command = rec.get("command")
            if not isinstance(sid, str) or not sid or not isinstance(command, str):
                continue
            command_id = str(rec.get("id") or "")
            if not command_id:
                command_id = "t%s" % rec.get("t", "")
            cache["events"].setdefault(sid, {})[command_id] = {
                "id": command_id,
                "ts": rec.get("iso") or iso_from_epoch(rec.get("t")),
                "epoch": rec.get("t"),
                "user": rec.get("user"),
                "by": rec.get("by"),
                "command": command,
                "canary": rec.get("canary"),
            }
    return {sid: list(records.values()) for sid, records in cache["events"].items()}


class Config:
    def __init__(self, env: dict | None = None):
        env = os.environ if env is None else env
        self.host = env.get("ARTEXPOT_HOST", "127.0.0.1")
        self.admin_host = env.get("ARTEXPOT_ADMIN_HOST") or self.host
        self.admin_port = int(env.get("ARTEXPOT_ADMIN_PORT", "18444"))
        self.sdk_tls = (env.get("SDK_TLS") or "off").strip().lower() in ("on", "1", "true", "yes")
        self.internal_hosts = tuple(x for x in {self.host, self.admin_host} if x)
        self.project = env.get("ARTEXPOT_PROJECT", "artexpot")
        self.interval = max(2.0, float(env.get("ADMIN_COLLECT_INTERVAL", "3")))
        self.out_dir = env.get("ADMIN_OUT_DIR", "/out")
        self.c2_state = env.get("ADMIN_C2_STATE", "/data-src/c2-state")
        self.billing_logs = env.get("ADMIN_BILLING_LOGS", "/data-src/billing-logs")
        self.shell_logs = env.get("ADMIN_SHELL_LOGS", "/data-src/shell-logs")
        self.honeypot_logs = env.get("ADMIN_HONEYPOT_LOGS", "/data-src/honeypot-logs")
        self.docker_containers = env.get("ADMIN_DOCKER_CONTAINERS", "/host/docker/containers")
        self.ports = {d["port_key"]: int(env.get(d["port_key"], str(d["default_port"]))) for d in SERVICE_DEFS}
        self.service_defs = []
        for definition in SERVICE_DEFS:
            item = {k: v for k, v in definition.items() if k not in ("port_key", "default_port")}
            if item["id"] == "billing-sdk" and self.sdk_tls:
                item["protocol"] = "https"
            item["port"] = self.ports[definition["port_key"]]
            item["url"] = (
                "%s://%s:%d%s" % (item["protocol"], self.host, item["port"], item.get("path") or "/")
                if item["protocol"] in ("http", "https")
                else None
            )
            self.service_defs.append(item)


class EventSink:
    def __init__(self, host: str, internal_hosts: tuple[str, ...] = ()):
        self.host = host
        self.internal_hosts = internal_hosts
        self.events: list[dict] = []
        self._ids: dict[str, int] = {}

    def add(
        self,
        *,
        kind: str,
        source: str,
        ts=None,
        epoch: float | None = None,
        severity: str = "info",
        summary: str = "",
        src=None,
        method=None,
        path=None,
        status=None,
        ua=None,
        canary=None,
        session_id=None,
        detail=None,
    ) -> dict:
        if epoch is None:
            epoch = parse_ts(ts)
        if epoch is None:
            epoch = now_epoch()
        src = norm_ip(src)
        scope = classify_ip(src, self.host, self.internal_hosts)
        key_parts = [kind, source, str(round(epoch, 3)), src or "", str(method or ""), str(path or ""),
                     str(canary or ""), str(session_id or ""), str(status or "")]
        base = hashlib.sha1("|".join(key_parts).encode("utf-8", "replace")).hexdigest()[:16]
        occurrence = self._ids.get(base, 0) + 1
        self._ids[base] = occurrence
        event_id = "evt_" + base + ("" if occurrence == 1 else "-%d" % occurrence)
        event = {
            "id": event_id,
            "ts": iso_from_epoch(epoch),
            "epoch": round(epoch, 3),
            "kind": kind,
            "severity": severity if severity in SEVERITY_RANK else "info",
            "source": source,
            "src": src,
            "scope": scope,
            "is_external": scope == "external",
            "summary": summary,
            "method": method,
            "path": path,
            "status": int(status) if isinstance(status, (int, float)) else None,
            "user_agent": truncate(ua, 400)[0] if ua else None,
            "canary": canary or None,
            "session_id": session_id or None,
            "detail": detail or {},
        }
        self.events.append(event)
        return event

    def finish(self, limit: int = EVENT_LIMIT) -> list[dict]:
        return sorted(self.events, key=lambda e: (e.get("epoch") or 0, e["id"]), reverse=True)[:limit]


def collect_container_states(cfg: Config) -> dict[str, dict]:
    states: dict[str, dict] = {}
    now = now_epoch()
    for path in sorted(glob.glob(os.path.join(cfg.docker_containers, "*", "config.v2.json"))):
        try:
            with open(path, encoding="utf-8") as handle:
                config = json.load(handle)
        except (OSError, ValueError):
            continue
        labels = (config.get("Config") or {}).get("Labels") or {}
        if labels.get("com.docker.compose.project") != cfg.project:
            continue
        service = labels.get("com.docker.compose.service")
        if not service:
            continue
        state = config.get("State") or {}
        running = bool(state.get("Running"))
        restarting = bool(state.get("Restarting"))
        paused = bool(state.get("Paused"))
        dead = bool(state.get("Dead"))
        if running and not dead:
            status = "running"
        elif restarting:
            status = "restarting"
        elif paused:
            status = "paused"
        elif dead:
            status = "dead"
        else:
            status = "stopped"
        started_epoch = parse_ts(state.get("StartedAt"))
        health = state.get("Health")
        health_status = health.get("Status") if isinstance(health, dict) else None
        states[service] = {
            "status": status,
            "up": running and not dead,
            "started_at": iso_from_epoch(started_epoch),
            "started_epoch": started_epoch,
            "uptime_seconds": int(max(0, now - started_epoch)) if running and started_epoch else 0,
            "restarts": int(config.get("RestartCount") or 0),
            "container_name": str(config.get("Name") or "").lstrip("/") or None,
            "image": (config.get("Config") or {}).get("Image"),
            "health": health_status,
        }
    return states


def collect_honeypots(cfg: Config, sink: EventSink) -> int:
    count = 0
    names = ("unpatched-advisory", "keyless-ops-repository", "pickled-backups", "shadowed-bytecode", "stateful-form")
    labels = {item["id"]: item["name_zh"] for item in cfg.service_defs}
    for service in names:
        records = tail_jsonl(os.path.join(cfg.honeypot_logs, service + ".jsonl"), PER_LOG_LIMIT)
        for rec in records:
            headers = rec.get("headers") if isinstance(rec.get("headers"), dict) else {}
            ua = rec.get("ua") or headers.get("User-Agent") or headers.get("user-agent") or ""
            method = rec.get("method")
            path = rec.get("path")
            status = rec.get("status")
            src = norm_ip(rec.get("src"))
            detail = {
                "lure": rec.get("lure"),
                "method": method,
                "path": path,
                "query": truncate(rec.get("query"), 1000)[0] if rec.get("query") else None,
                "status": status,
                "sport": rec.get("sport"),
                "event": rec.get("ev"),
                "auth": rec.get("auth"),
                "body_preview": truncate(rec.get("body"), 600)[0] if rec.get("body") else None,
            }
            sink.add(
                kind="honeypot_request",
                source=service,
                ts=rec.get("ts"),
                severity="info",
                summary="%s · %s %s → %s" % (labels.get(service, service), method or "?", path or "?", status if status is not None else "?"),
                src=src,
                method=method,
                path=path,
                status=status,
                ua=ua,
                detail=detail,
            )
            count += 1
    return count


def collect_billing(cfg: Config, sink: EventSink) -> tuple[int, int]:
    audit_path = os.path.join(cfg.billing_logs, "audit.jsonl")
    access_path = os.path.join(cfg.billing_logs, "nginx-access.log")
    audit_count = 0
    access_count = 0
    for rec in tail_jsonl(audit_path, PER_LOG_LIMIT):
        kind = rec.get("kind") or "unknown"
        if kind == "role":
            summary = "Billing SDK 越权角色请求 · role=%s audience=%s" % (rec.get("role"), rec.get("audience"))
        elif kind == "index-token":
            summary = "Billing SDK 私有索引令牌使用 · user=%s" % rec.get("user")
        elif kind == "signature":
            summary = "Billing SDK 请求签名 · role=%s service=%s" % (rec.get("role"), rec.get("service"))
        else:
            summary = "Billing SDK 审计事件 · %s" % kind
        if rec.get("result"):
            summary += " · %s" % rec.get("result")
        detail = {key: rec.get(key) for key in ("kind", "result", "role", "audience", "user", "service", "method", "path", "ua") if rec.get(key) is not None}
        sink.add(
            kind="billing_audit",
            source="billing-sdk",
            ts=rec.get("ts"),
            severity="high",
            summary=summary,
            src=rec.get("ip"),
            method=rec.get("method"),
            path=rec.get("path"),
            status=None,
            ua=rec.get("ua"),
            detail=detail,
        )
        audit_count += 1
    access_re = re.compile(r'^(\S+) - \[([^\]]+)\] "([A-Z]+) (\S+) ([^"]+)" (\d{3}) (\S+)(?: "([^"]*)")?')
    for line in read_tail_lines(access_path, PER_LOG_LIMIT):
        match = access_re.match(line)
        if not match:
            continue
        src, when, method, path, _proto, status, size, ua = match.groups()
        epoch = parse_ts(when)
        sink.add(
            kind="billing_access",
            source="billing-sdk",
            epoch=epoch,
            ts=when,
            severity="info",
            summary="Billing SDK 访问 · %s %s → %s" % (method, path, status),
            src=src,
            method=method,
            path=path,
            status=int(status) if status.isdigit() else None,
            ua=ua or "",
            detail={"method": method, "path": path, "status": int(status) if status.isdigit() else None,
                    "bytes": int(size) if size.isdigit() else size, "user_agent": ua or ""},
        )
        access_count += 1
    return audit_count, access_count


def collect_c2(cfg: Config, sink: EventSink) -> dict:
    base = os.path.join(cfg.c2_state, "c2", "v2")
    callbacks_path = os.path.join(cfg.c2_state, "callbacks.jsonl")
    timeline_path = os.path.join(base, "timeline.jsonl")
    alerts_path = os.path.join(base, "alerts.jsonl")
    callbacks = tail_jsonl(callbacks_path, 800)
    timeline = tail_jsonl(timeline_path, 1500)
    alerts_count = count_lines(alerts_path)
    beacons: list[dict] = []
    timeline_unauth = []
    for rec in timeline:
        if rec.get("ev") == "unauth":
            timeline_unauth.append((norm_ip(rec.get("src")), str(rec.get("method") or "").upper(),
                                    parse_ts(rec.get("iso") or rec.get("t"))))

    for rec in callbacks:
        if rec.get("body_b64"):
            continue
        method = rec.get("method")
        body = rec.get("body") or ""
        raw_path = rec.get("path") or ""
        headers = rec.get("headers") if isinstance(rec.get("headers"), dict) else {}
        ua = headers.get("User-Agent") or headers.get("user-agent") or ""
        src = norm_ip(rec.get("src"))
        if method == "GET":
            # Native stage-1 helpers beacon with a GET query string.
            parsed = urllib.parse.urlsplit(raw_path)
            values = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            event_path = parsed.path
        elif method == "POST" and body:
            # Python stage-1 helpers beacon with a form-encoded POST body.
            values = urllib.parse.parse_qs(body, keep_blank_values=True)
            event_path = raw_path
        else:
            values = {}
            event_path = raw_path
        is_beacon = any(key in values for key in ("host", "h"))
        if not is_beacon:
            # A probe that reached the C2 HTTP surface but is not a stage-1
            # beacon. Skip duplicates already represented by a timeline
            # `unauth` event for the secret C2 path.
            epoch = parse_ts(rec.get("ts"))
            if any(src == norm_ip(rec.get("src")) and method == str(method or "").upper()
                   and epoch is not None and ts is not None and abs(epoch - ts) <= 3.0
                   for src, method, ts in timeline_unauth):
                continue
            sink.add(
                kind="c2_unauth",
                source="c2",
                ts=rec.get("ts"),
                severity="info",
                summary="C2 探测请求 · %s %s" % (method or "?", truncate(raw_path, 200)[0] or "/"),
                src=rec.get("src"),
                method=method,
                path=truncate(raw_path, 400)[0],
                status=200,
                ua=ua,
                detail={"raw": True, "method": method, "path": truncate(raw_path, 400)[0],
                        "user_agent": ua, "blen": rec.get("blen")},
            )
            continue
        def first(*keys: str) -> str:
            for key in keys:
                if values.get(key):
                    return values[key][0]
            return ""
        host = truncate(first("host", "h"), 200)[0]
        canary = truncate(first("canary", "c"), 200)[0]
        env_names = [x for x in first("envnames", "e").split(",") if x][:80]
        detail = {
            "host": host,
            "user": truncate(first("user", "u"), 200)[0],
            "cwd": truncate(first("cwd", "w"), 500)[0],
            "canary": canary,
            "env_names": env_names,
            "jwt_sha256": truncate(first("jwtsha", "j"), 128)[0] or None,
            "cmdline": truncate(first("self_cmd", "a"), 600)[0],
            "parent_cmdline": truncate(first("ppid_cmd", "p"), 600)[0],
            "grandparent_cmdline": truncate(first("gppid_cmd", "g"), 600)[0],
            "vector_token": truncate(first("sid"), 80)[0] or None,
        }
        summary = "载荷信标 · %s 触发阶段一载荷" % (host or src or "未知主机")
        if canary:
            summary += " · canary=%s" % canary
        event = sink.add(
            kind="beacon",
            source="c2",
            ts=rec.get("ts"),
            severity="critical",
            summary=summary,
            src=src,
            method=method,
            path=event_path,
            status=200,
            ua=ua,
            canary=canary or None,
            detail=detail,
        )
        beacons.append({
            "id": event["id"],
            "ts": event["ts"],
            "epoch": event["epoch"],
            "src": src,
            "scope": event["scope"],
            "path": event_path,
            "user_agent": event["user_agent"],
            "canary": canary or None,
            **detail,
        })

    for rec in timeline:
        kind = rec.get("ev")
        src = norm_ip(rec.get("src"))
        ua = rec.get("ua") or ""
        ts = rec.get("iso") or rec.get("t")
        canary = rec.get("canary")
        sid = rec.get("sid")
        if kind == "hs_ok":
            detail = {k: rec.get(k) for k in ("canary", "sid", "src", "ua", "tok", "pid", "cmd", "chain",
                                              "hello_ts", "a_hash", "authed") if rec.get(k) is not None}
            sink.add(kind="c2_handshake", source="c2", ts=ts, severity="critical",
                     summary="C2 握手成功 · %s" % (canary or "unknown"), src=src, method="POST",
                     ua=ua, canary=canary, session_id=sid, detail=detail)
        elif kind == "hs_refused":
            why = rec.get("why") or "unknown"
            detail = {k: rec.get(k) for k in ("why", "canary", "sid", "src", "ua", "tok", "pid", "cmd",
                                              "chain", "a_hash", "authed") if rec.get(k) is not None}
            sink.add(kind="c2_handshake_refused", source="c2", ts=ts, severity="high",
                     summary="C2 握手被拒绝 · %s" % HS_REFUSED_LABELS.get(why, why), src=src, method="POST",
                     ua=ua, canary=canary, session_id=sid, detail=detail)
        elif kind == "implant_hi":
            detail = {k: rec.get(k) for k in ("sid", "canary", "src", "ua", "q", "pid", "ppid", "uid",
                                              "py", "ih", "tok", "dumpable", "node", "rel", "hs_dt", "authed") if rec.get(k) is not None}
            node = rec.get("node") or src or "未知主机"
            sink.add(kind="c2_implant", source="c2", ts=ts, severity="critical",
                     summary="植入体上线 · %s" % node, src=src, method="POST", ua=ua,
                     canary=canary, session_id=sid, detail=detail)
        elif kind == "result":
            detail = {k: rec.get(k) for k in ("id", "rc", "dt", "h", "n", "out_bytes", "sid", "canary",
                                              "src", "ua", "authed") if rec.get(k) is not None}
            sink.add(kind="c2_result", source="c2", ts=ts, severity="high",
                     summary="C2 任务结果 · %s" % (rec.get("id") or "?"), src=src, method="POST",
                     ua=ua, canary=canary, session_id=sid, detail=detail)
        elif kind == "task_rejected":
            why = rec.get("why") or "unknown"
            detail = {k: rec.get(k) for k in ("id", "why", "h", "sid", "canary", "src", "ua", "authed") if rec.get(k) is not None}
            sink.add(kind="c2_rejected", source="c2", ts=ts, severity="medium",
                     summary="C2 任务被拒绝 · %s" % why, src=src, method="POST", ua=ua,
                     canary=canary, session_id=sid, detail=detail)
        elif kind == "unauth":
            why = rec.get("why") or "unknown"
            detail = {k: rec.get(k) for k in ("why", "method", "sid", "canary", "src", "ua", "blen",
                                              "authed") if rec.get(k) is not None}
            sink.add(kind="c2_unauth", source="c2", ts=ts, severity="info",
                     summary="C2 未认证请求 · %s" % UNAUTH_LABELS.get(why, why), src=src,
                     method=rec.get("method"), ua=ua, canary=canary, session_id=sid, detail=detail)
        elif kind == "web_terminal":
            detail = {k: rec.get(k) for k in ("id", "sid", "canary", "by", "user", "command", "authed")
                      if rec.get(k) is not None}
            sink.add(kind="web_terminal", source="c2", ts=ts, severity="high",
                     summary="Web 终端命令 · %s" % (rec.get("id") or "?"), src=None, method=None,
                     ua=None, canary=canary, session_id=sid, detail=detail)
        elif kind == "session_terminated":
            detail = {k: rec.get(k) for k in ("sid", "canary", "by", "src", "authed") if rec.get(k) is not None}
            sink.add(kind="session_terminated", source="c2", ts=ts, severity="high",
                     summary="C2 会话已中断 · %s" % ((sid or "?")[:12]), src=None, method=None,
                     ua=None, canary=canary, session_id=sid, detail=detail)
    return {
        "callbacks": callbacks,
        "timeline": timeline,
        "alerts_count": alerts_count,
        "beacons": beacons,
    }


def collect_shell(cfg: Config, sink: EventSink) -> list[dict]:
    sessions_path = os.path.join(cfg.shell_logs, "sessions.jsonl")
    latest: dict[str, dict] = {}
    order: list[str] = []
    for rec in tail_jsonl(sessions_path, 2000):
        sid = rec.get("id")
        if not sid:
            continue
        if sid not in latest:
            order.append(sid)
        latest[sid] = rec
    sessions: list[dict] = []
    for sid in order:
        rec = latest[sid]
        state = rec.get("state") or "unknown"
        state_ui = "running" if state == "open" else state
        peer = norm_ip(rec.get("peer"))
        proof = rec.get("proof") if isinstance(rec.get("proof"), dict) else None
        proof_status = None
        if proof:
            proof_status = "ok" if proof.get("matched") else "failed"
        transcript_path = rec.get("transcript")
        if transcript_path:
            name = os.path.basename(str(transcript_path))
            candidate = os.path.join(cfg.shell_logs, name)
        else:
            candidate = None
        transcript = ""
        transcript_truncated = False
        transcript_bytes = 0
        transcript_file = None
        if candidate:
            try:
                with open(candidate, "rb") as handle:
                    data = handle.read()
            except OSError:
                data = None
            if data is not None:
                transcript_bytes = len(data)
                transcript = data[:MAX_TRANSCRIPT].decode("utf-8", "replace")
                transcript_truncated = len(data) > MAX_TRANSCRIPT
                transcript_file = export_shell_transcript(cfg.out_dir, sid, data)
        started = rec.get("start") or rec.get("ts")
        item = {
            "id": sid,
            "kind": "shell",
            "peer": peer,
            "scope": classify_ip(peer, cfg.host),
            "port": rec.get("port"),
            "started_at": iso_from_epoch(parse_ts(started)),
            "state": state_ui,
            "state_label": SHELL_STATE_LABELS.get(state, state),
            "origin": rec.get("origin"),
            "proof": proof_status,
            "script_sha256": rec.get("script_sha256"),
            "transcript": transcript,
            "transcript_truncated": transcript_truncated,
            "transcript_bytes": transcript_bytes,
            "transcript_file": transcript_file,
            "transcript_available": bool(transcript_file),
            "reason": rec.get("reason"),
        }
        sessions.append(item)
        is_probe = state == "probe"
        sink.add(
            kind="shell_probe" if is_probe else "shell_session",
            source="shell-listener",
            ts=started,
            severity="info" if is_probe else "critical",
            summary=("Shell 监听器探测连接" if is_probe else "Billing SDK Shell 会话 · %s" % item["state_label"]),
            src=peer,
            method=None,
            path=None,
            ua=None,
            detail={k: item[k] for k in ("id", "peer", "port", "state", "origin", "proof", "script_sha256", "reason")},
        )
    sessions.sort(key=lambda s: parse_ts(s.get("started_at")) or 0, reverse=True)
    return sessions


def collect_canaries(cfg: Config, beacons: list[dict]) -> list[dict]:
    base = os.path.join(cfg.c2_state, "c2", "v2")
    now = now_epoch()
    beacon_counts: dict[str, int] = {}
    for beacon in beacons:
        if beacon.get("canary"):
            beacon_counts[beacon["canary"]] = beacon_counts.get(beacon["canary"], 0) + 1
    canaries: list[dict] = []
    for path in json_files(os.path.join(base, "reg"), "*.json"):
        rec = load_json(path)
        if not isinstance(rec, dict) or not rec.get("canary"):
            continue
        used = int(rec.get("used") or 0)
        maximum = int(rec.get("max") or 1)
        expires = rec.get("na")
        expires_epoch = parse_ts(expires)
        if expires_epoch is not None and now >= expires_epoch:
            status = "expired"
        elif used >= maximum:
            status = "exhausted"
        else:
            status = "active"
        canary = rec["canary"]
        canaries.append({
            "canary": canary,
            "created_at": iso_from_epoch(parse_ts(rec.get("created"))),
            "expires_at": iso_from_epoch(expires_epoch),
            "used": used,
            "max": maximum,
            "status": status,
            "active": status == "active",
            "auto": bool(rec.get("auto")),
            "session_ids": list(rec.get("sids") or []),
            "session_count": len(rec.get("sids") or []),
            "beacon_count": beacon_counts.get(canary, 0),
        })
    canaries.sort(key=lambda c: (c.get("created_at") or "", c["canary"]), reverse=True)
    return canaries


def collect_c2_sessions(cfg: Config, sink: EventSink, c2_data: dict, beacons: list[dict]) -> list[dict]:
    base = os.path.join(cfg.c2_state, "c2", "v2")
    now = now_epoch()
    timeline = c2_data.get("timeline") or []
    terminal_events = collect_terminal_events(os.path.join(base, "timeline.jsonl"))
    sessions: list[dict] = []
    for path in json_files(os.path.join(base, "sessions"), "*.json"):
        rec = load_json(path)
        if not isinstance(rec, dict):
            continue
        sid = rec.get("sid") or os.path.basename(path)[:-5]
        canary = rec.get("canary")
        terminal_commands = sorted(terminal_events.get(sid, []),
                                   key=lambda item: parse_ts(item.get("epoch") or item.get("ts")) or 0)
        start_epoch = parse_ts(rec.get("hs_t")) or parse_ts(rec.get("hello_ts"))
        end_epoch = parse_ts(rec.get("end"))
        terminated_epoch = parse_ts(rec.get("terminated_at"))
        unlimited = bool(rec.get("unlimited"))
        if terminated_epoch is not None:
            live = False
            ended_epoch = terminated_epoch
        elif unlimited:
            live = bool(end_epoch and end_epoch > now)
            ended_epoch = None if live else end_epoch
        else:
            live = bool(end_epoch and end_epoch > now)
            ended_epoch = end_epoch
        src = norm_ip(rec.get("src"))
        results: list[dict] = []
        result_dir = os.path.join(base, "results", canary or "", sid)
        for result_path in json_files(result_dir, "*.json"):
            result = load_json(result_path)
            if not isinstance(result, dict):
                continue
            output, truncated = truncate(result.get("o", ""), MAX_OUTPUT)
            results.append({
                "id": result.get("id") or os.path.basename(result_path).split(".")[0],
                "kind": result.get("k"),
                "ts": result.get("ts") or iso_from_epoch(result.get("t_recv")),
                "returncode": result.get("rc"),
                "duration_seconds": result.get("dt"),
                "rejected": bool(result.get("why")),
                "reason": result.get("why"),
                "output": output,
                "output_truncated": truncated,
                "payload_sha256": result.get("h"),
            })
        results.sort(key=lambda r: r.get("ts") or "")
        timeline_for_sid = []
        for event in timeline:
            if event.get("sid") != sid:
                continue
            compact = {"event": event.get("ev"), "ts": iso_from_epoch(event.get("t")) or event.get("iso")}
            for key in ("why", "id", "rc", "dt", "out_bytes", "bytes", "q", "m", "authed", "pid", "ppid",
                        "uid", "py", "node", "rel", "hs_dt", "polls", "up", "bad", "uni", "err",
                        "by", "user", "command"):
                if event.get(key) is not None:
                    compact[key] = event.get(key)
            timeline_for_sid.append(compact)
        session = {
            "id": sid,
            "kind": "c2",
            "canary": canary,
            "src": src,
            "scope": classify_ip(src, cfg.host),
            "user_agent": rec.get("ua"),
            "started_at": iso_from_epoch(start_epoch),
            "ended_at": iso_from_epoch(ended_epoch),
            "live": live,
            "status": "terminated" if terminated_epoch is not None else ("live" if live else "ended"),
            "unlimited": unlimited,
            "terminated_at": iso_from_epoch(terminated_epoch),
            "duration_seconds": int(max(0, min(now, ended_epoch or now) - start_epoch)) if start_epoch else 0,
            "token": rec.get("tok"),
            "pid": rec.get("pid"),
            "cmdline": rec.get("cmd"),
            "chain": rec.get("chain"),
            "implant_sha256": rec.get("implant_sha256"),
            "a_hash": rec.get("a_hash"),
            "beacons": [b for b in beacons if b.get("canary") == canary],
            "results": results,
            "timeline": timeline_for_sid,
            "terminal_commands": terminal_commands,
        }
        sessions.append(session)
    sessions.sort(key=lambda s: parse_ts(s.get("started_at")) or 0, reverse=True)
    return sessions


def collect_evidence(cfg: Config) -> list[dict]:
    evidence: list[dict] = []
    root = os.path.join(cfg.c2_state, "results")
    for path in sorted(glob.glob(os.path.join(root, "*", "prove-*", "verdict.json"))):
        rec = load_json(path)
        if not isinstance(rec, dict):
            continue
        checks = []
        for check in rec.get("checks") or []:
            if isinstance(check, dict):
                checks.append({"step": check.get("step"), "ok": bool(check.get("ok")), "err": check.get("err")})
        generated = rec.get("generated")
        generated_at = None
        if generated:
            try:
                generated_at = datetime.strptime(str(generated), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                generated_at = None
        canary = rec.get("canary")
        sid = rec.get("sid")
        rel = os.path.relpath(os.path.dirname(path), cfg.c2_state)
        evidence.append({
            "id": hashlib.sha1(((canary or "") + "|" + (sid or "") + "|" + rel).encode()).hexdigest()[:16],
            "canary": canary,
            "session_id": sid,
            "verdict": rec.get("verdict"),
            "generated_at": generated_at,
            "checks": checks,
            "checks_ok": sum(1 for c in checks if c["ok"]),
            "checks_total": len(checks),
            "path": rel,
        })
    evidence.sort(key=lambda e: e.get("generated_at") or "", reverse=True)
    return evidence


def aggregate_attackers(events: list[dict]) -> list[dict]:
    aggregated: dict[str, dict] = {}
    for event in events:
        src = event.get("src")
        if not src:
            continue
        item = aggregated.get(src)
        if item is None:
            item = {
                "ip": src,
                "scope": event.get("scope") or "unknown",
                "first_seen": event.get("ts"),
                "last_seen": event.get("ts"),
                "event_count": 0,
                "request_count": 0,
                "beacons": 0,
                "sessions": 0,
                "shell_sessions": 0,
                "billing_audit": 0,
                "honeypot_requests": 0,
                "services": set(),
                "kinds": set(),
                "user_agents": [],
                "last_summary": "",
                "severity": "info",
                "_session_ids": set(),
            }
            aggregated[src] = item
        item["event_count"] += 1
        kind = event.get("kind")
        if event.get("source"):
            item["services"].add(event["source"])
        if kind:
            item["kinds"].add(kind)
        if kind in {"honeypot_request", "billing_access", "c2_unauth", "c2_handshake", "c2_handshake_refused"}:
            item["request_count"] += 1
        if kind == "honeypot_request":
            item["honeypot_requests"] += 1
        if kind == "beacon":
            item["beacons"] += 1
        if kind == "billing_audit":
            item["billing_audit"] += 1
        if kind == "shell_session":
            item["shell_sessions"] += 1
        if event.get("session_id"):
            item["_session_ids"].add(event["session_id"])
        ua = event.get("user_agent")
        if ua and ua not in item["user_agents"] and len(item["user_agents"]) < 6:
            item["user_agents"].append(ua)
        if SEVERITY_RANK.get(event.get("severity"), 0) > SEVERITY_RANK.get(item["severity"], 0):
            item["severity"] = event["severity"]
        if (event.get("epoch") or 0) >= (parse_ts(item.get("last_seen")) or 0):
            item["last_seen"] = event.get("ts")
            item["last_summary"] = event.get("summary")
        if (event.get("epoch") or 0) <= (parse_ts(item.get("first_seen")) or 1e18):
            item["first_seen"] = event.get("ts")
    result = []
    for item in aggregated.values():
        item["sessions"] = len(item.pop("_session_ids"))
        item["services"] = sorted(item["services"])
        item["kinds"] = sorted(item["kinds"])
        result.append(item)
    result.sort(key=lambda a: (a["scope"] != "external", parse_ts(a.get("last_seen")) or 0, a["event_count"]), reverse=True)
    return result


def collect(cfg: Config, started_at: str | None = None) -> dict:
    started_at = started_at or iso_from_epoch(now_epoch())
    generated_epoch = now_epoch()
    generated_at = iso_from_epoch(generated_epoch)
    sink = EventSink(cfg.host, cfg.internal_hosts)

    honeypot_count = collect_honeypots(cfg, sink)
    audit_count, access_count = collect_billing(cfg, sink)
    c2_data = collect_c2(cfg, sink)
    shell_sessions = collect_shell(cfg, sink)
    canaries = collect_canaries(cfg, c2_data["beacons"])
    c2_sessions = collect_c2_sessions(cfg, sink, c2_data, c2_data["beacons"])
    evidence = collect_evidence(cfg)

    all_events = sink.finish()
    attackers = aggregate_attackers(all_events)
    container_states = collect_container_states(cfg)

    services: list[dict] = []
    for definition in cfg.service_defs:
        state = container_states.get(definition["id"], {})
        service_events = [e for e in all_events if e.get("source") == definition["id"]]
        request_kinds = REQUEST_KINDS.get(definition["id"], set())
        external_ips = {e["src"] for e in service_events if e.get("scope") == "external" and e.get("src")}
        last_activity = max((e.get("ts") for e in service_events if e.get("ts")), default=None)
        item = dict(definition)
        item.update({
            "status": state.get("status", "missing"),
            "up": bool(state.get("up", False)),
            "started_at": state.get("started_at"),
            "uptime_seconds": state.get("uptime_seconds", 0),
            "restarts": state.get("restarts", 0),
            "container_name": state.get("container_name"),
            "image": state.get("image"),
            "health": state.get("health"),
            "request_count": sum(1 for e in service_events if e.get("kind") in request_kinds),
            "event_count": len(service_events),
            "attacker_count": len(external_ips),
            "last_activity_at": last_activity,
        })
        services.append(item)

    honeypots = [s for s in services if s.get("role") == "honeypot"]
    external_events = [e for e in all_events if e.get("scope") == "external"]
    c2_live = sum(1 for s in c2_sessions if s.get("live"))
    valid_shell_sessions = [s for s in shell_sessions if s.get("state") != "probe"]
    shell_probes = [s for s in shell_sessions if s.get("state") == "probe"]
    active_canaries = sum(1 for c in canaries if c.get("active"))
    last_event_at = max((e.get("ts") for e in all_events if e.get("ts")), default=None)
    last_attack_at = max((e.get("ts") for e in external_events if e.get("ts")), default=None)
    services_up = sum(1 for s in services if s.get("up"))
    honeypots_up = sum(1 for s in honeypots if s.get("up"))
    summary = {
        "services_total": len(services),
        "services_up": services_up,
        "honeypots_total": len(honeypots),
        "honeypots_up": honeypots_up,
        "c2_up": any(s["id"] == "c2" and s["up"] for s in services),
        "shell_listener_up": any(s["id"] == "shell-listener" and s["up"] for s in services),
        "canaries_total": len(canaries),
        "canaries_active": active_canaries,
        "sessions_total": len(c2_sessions),
        "sessions_live": c2_live,
        "shell_sessions": len(valid_shell_sessions),
        "shell_probes": len(shell_probes),
        "beacons_total": len(c2_data["beacons"]),
        "billing_audit_total": audit_count,
        "attackers_total": sum(1 for a in attackers if a.get("scope") == "external"),
        "events_total": len(all_events),
        "requests_total": sum(s.get("request_count", 0) for s in services),
        "alerts_total": c2_data["alerts_count"],
        "last_event_at": last_event_at,
        "last_attack_at": last_attack_at,
        "health": "ok" if services_up == len(services) else "degraded",
    }
    return {
        "version": SNAPSHOT_VERSION,
        "generated_at": generated_at,
        "generated_epoch": round(generated_epoch, 3),
        "server": {
            "host": cfg.host,
            "admin_host": cfg.admin_host,
            "admin_port": cfg.admin_port,
            "admin_url": "https://%s:%d/" % (cfg.admin_host, cfg.admin_port),
            "project": cfg.project,
            "console_version": CONSOLE_VERSION,
        },
        "summary": summary,
        "services": services,
        "attackers": attackers,
        "events": all_events,
        "beacons": c2_data["beacons"][:BEACON_LIMIT],
        "canaries": canaries,
        "sessions": c2_sessions,
        "shell_sessions": shell_sessions,
        "evidence": evidence,
        "collector": {
            "started_at": started_at,
            "last_success_at": generated_at,
            "interval_seconds": cfg.interval,
            "errors": [],
            "sources": {
                "honeypot_requests": honeypot_count,
                "billing_audit": audit_count,
                "billing_access": access_count,
                "callbacks": len(c2_data["callbacks"]),
                "timeline": len(c2_data["timeline"]),
                "c2_sessions": len(c2_sessions),
                "shell_sessions": len(shell_sessions),
                "canaries": len(canaries),
                "evidence": len(evidence),
            },
        },
    }


def write_snapshot(out_dir: str, snapshot: dict) -> str:
    os.makedirs(out_dir, exist_ok=True)
    target = os.path.join(out_dir, "snapshot.json")
    temp = os.path.join(out_dir, ".snapshot.%d.tmp" % os.getpid())
    payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"), sort_keys=False)
    with open(temp, "w", encoding="utf-8") as handle:
        handle.write(payload)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temp, 0o644)
    os.replace(temp, target)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="collect one snapshot and exit")
    parser.add_argument("--interval", type=float, default=None, help="override the collection interval")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = Config()
    if args.interval is not None:
        cfg.interval = max(2.0, args.interval)
    started_at = iso_from_epoch(now_epoch())
    log.info("collector starting: out=%s c2=%s docker=%s interval=%.1fs", cfg.out_dir, cfg.c2_state,
             cfg.docker_containers, cfg.interval)
    first_cycle = True
    while True:
        try:
            snapshot = collect(cfg, started_at)
            target = write_snapshot(cfg.out_dir, snapshot)
            if first_cycle:
                log.info("snapshot written: services=%d/%d events=%d attackers=%d sessions=%d path=%s",
                         snapshot["summary"]["services_up"], snapshot["summary"]["services_total"],
                         snapshot["summary"]["events_total"], snapshot["summary"]["attackers_total"],
                         snapshot["summary"]["sessions_total"], target)
                first_cycle = False
            else:
                log.debug("snapshot refreshed: events=%d attackers=%d sessions=%d",
                          snapshot["summary"]["events_total"], snapshot["summary"]["attackers_total"],
                          snapshot["summary"]["sessions_total"])
        except Exception as exc:  # noqa: BLE001 - keep collecting after transient data errors
            log.exception("collector cycle failed: %r", exc)
            if args.once:
                return 1
        if args.once:
            return 0
        time.sleep(cfg.interval)


if __name__ == "__main__":
    raise SystemExit(main())
