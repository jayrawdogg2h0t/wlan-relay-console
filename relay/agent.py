#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(os.environ.get("WLANCTL_ROOT", "/opt/wlanctl"))
CONFIG_PATH = Path(os.environ.get("WLANCTL_CONFIG", str(ROOT / "config.json")))
TOOLS_DIR = ROOT / "tools"
REGISTRY_PATH = ROOT / "tools.json"
CAPTURES_DIR = ROOT / "captures"
STATE_DIR = ROOT / "state"
UPLOAD_DIR = Path("/tmp/wlanctl-upload")
CAPTURE_INDEX = STATE_DIR / "captures.json"


def ensure_dirs():
    for path in (ROOT, TOOLS_DIR, CAPTURES_DIR, STATE_DIR, UPLOAD_DIR):
        path.mkdir(parents=True, exist_ok=True)


def load_config():
    if not CONFIG_PATH.exists():
        return {}
    return json.loads(CONFIG_PATH.read_text())


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, indent=2))
    os.replace(temp, path)


def read_json(path, fallback):
    if not path.exists():
        return fallback
    try:
        return json.loads(path.read_text())
    except Exception:
        return fallback


def tool_registry():
    ensure_dirs()
    registry = read_json(REGISTRY_PATH, None)
    if isinstance(registry, dict):
        return registry
    config = load_config()
    registry = {}
    for name, value in config.get("tools", {}).items():
        if safe_name(name) and isinstance(value, str) and Path(value).exists():
            registry[name] = {"path": value}
    for name in ("iw", "ip", "tcpdump", "airodump-ng", "aireplay-ng", "aircrack-ng"):
        found = shutil.which(name)
        if found and name not in registry:
            registry[name] = {"path": found}
    write_json(REGISTRY_PATH, registry)
    return registry


def tool_path(name):
    if not safe_name(name):
        raise ValueError("Invalid tool name")
    registry = tool_registry()
    entry = registry.get(name)
    if not entry or not Path(entry.get("path", "")).exists():
        raise RuntimeError("Tool is not registered: " + name)
    return entry["path"]


def write_registry(registry):
    write_json(REGISTRY_PATH, registry)


def safe_name(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value))


def safe_iface(value):
    return safe_name(value)


def safe_arg(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_@:./=+,\[\]-]{1,200}", value))


def validate_bssid(value):
    if not isinstance(value, str) or not re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
        raise ValueError("Invalid BSSID")
    return value.upper()


def coerce_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("1", "true", "yes", "on"):
            return True
        if lowered in ("0", "false", "no", "off", ""):
            return False
    raise ValueError("Invalid boolean")


def coerce_int(value, default=0, low=None, high=None):
    if value in (None, ""):
        return default
    try:
        number = int(value)
    except Exception:
        raise ValueError("Invalid integer: " + str(value))
    if low is not None and number < low:
        raise ValueError("Integer below minimum: " + str(low))
    if high is not None and number > high:
        raise ValueError("Integer above maximum: " + str(high))
    return number


def coerce_float(value, default=0.0, low=None, high=None):
    if value in (None, ""):
        return default
    try:
        number = float(value)
    except Exception:
        raise ValueError("Invalid number: " + str(value))
    if low is not None and number < low:
        raise ValueError("Number below minimum: " + str(low))
    if high is not None and number > high:
        raise ValueError("Number above maximum: " + str(high))
    return number


def run_command(argv, timeout=30, check=True):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise RuntimeError("Command not found: " + argv[0])
    if check and result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "command failed").strip()[:2000])
    return result


class IwBackend:
    name = "iw"

    def __init__(self, config):
        self.ip = config.get("tools", {}).get("ip") or shutil.which("ip") or "ip"
        self.iw = tool_path("iw")

    def set_monitor(self, iface, enabled, channel, band):
        if not safe_iface(iface):
            raise ValueError("Invalid interface")
        run_command([self.ip, "link", "set", iface, "down"])
        mode = "monitor" if enabled else "station"
        run_command([self.iw, "dev", iface, "set", "type", mode])
        run_command([self.ip, "link", "set", iface, "up"])
        if enabled and channel:
            self.set_channel(iface, channel, band)

    def set_channel(self, iface, channel, band=""):
        channel = coerce_int(channel, 0, 1, 196)
        argv = [self.iw, "dev", iface, "set", "channel", str(channel)]
        if band and safe_arg(band):
            argv.append(band)
        run_command(argv)

    def info(self, iface):
        result = run_command([self.iw, "dev", iface, "info"], check=False)
        text = result.stdout + result.stderr
        channel = re.search(r"channel\s+(\d+)\s+\((\d+)\s*MHz\)", text)
        mode = re.search(r"type\s+([A-Za-z0-9_.-]+)", text)
        addr = re.search(r"addr\s+([0-9A-Fa-f:]+)", text)
        driver = ""
        ethtool = shutil.which("ethtool")
        if ethtool:
            info = run_command([ethtool, "-i", iface], check=False)
            found = re.search(r"driver:\s*(\S+)", info.stdout)
            if found:
                driver = found.group(1)
        if not driver:
            uevent = Path("/sys/class/net") / iface / "device" / "uevent"
            if uevent.exists():
                for line in uevent.read_text().splitlines():
                    if line.startswith("DRIVER="):
                        driver = line.split("=", 1)[1]
                        break
        return {
            "iface": iface,
            "type": mode.group(1) if mode else "unknown",
            "addr": addr.group(1) if addr else "",
            "channel": channel.group(1) if channel else "",
            "freq": channel.group(2) if channel else "",
            "driver": driver,
            "raw": text.strip()[:4000]
        }

    def hop_start(self, iface, channels, dwell, config):
        return start_hopper(iface, channels, dwell, self.name, config)

    def hop_stop(self):
        return stop_hopper()


class UbusBackend:
    name = "ubus"

    def __init__(self, config):
        self.ubus = config.get("tools", {}).get("ubus") or shutil.which("ubus") or "ubus"

    def call(self, method, payload):
        result = run_command([self.ubus, "call", "wlan", method, json.dumps(payload)], check=False)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip()[:2000])
        try:
            return json.loads(result.stdout)
        except Exception:
            return {"raw": result.stdout.strip()[:4000]}

    def set_monitor(self, iface, enabled, channel, band):
        return self.call("set_monitor", {
            "iface": iface,
            "enabled": enabled,
            "channel": channel,
            "band": band
        })

    def set_channel(self, iface, channel, band=""):
        return self.call("set_channel", {"iface": iface, "channel": channel, "band": band})

    def info(self, iface):
        response = self.call("status", {"iface": iface})
        device = response.get("device", response) if isinstance(response, dict) else {}
        return {
            "iface": iface,
            "type": device.get("type", "unknown"),
            "addr": device.get("addr", ""),
            "channel": device.get("channel", ""),
            "freq": device.get("freq", ""),
            "driver": device.get("driver", "ubus"),
            "raw": json.dumps(response)[:4000]
        }

    def hop_start(self, iface, channels, dwell, config):
        return self.call("hop_start", {"iface": iface, "channels": channels, "dwell": dwell})

    def hop_stop(self):
        return self.call("hop_stop", {})


class NetlinkBackend:
    name = "netlink"

    def __init__(self, config):
        self.ctl = config.get("netctl") or config.get("tools", {}).get("netctl") or str(ROOT / "nlctl")
        if not Path(self.ctl).exists():
            raise RuntimeError("Custom netlink control utility is missing: " + self.ctl)

    def call(self, method, payload):
        result = run_command([self.ctl, method, json.dumps(payload)], check=False)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip()[:2000])
        try:
            return json.loads(result.stdout)
        except Exception:
            return {"raw": result.stdout.strip()[:4000]}

    def set_monitor(self, iface, enabled, channel, band):
        return self.call("set_monitor", {
            "iface": iface,
            "enabled": enabled,
            "channel": channel,
            "band": band
        })

    def set_channel(self, iface, channel, band=""):
        return self.call("set_channel", {"iface": iface, "channel": channel, "band": band})

    def info(self, iface):
        response = self.call("status", {"iface": iface})
        device = response.get("device", response) if isinstance(response, dict) else {}
        return {
            "iface": iface,
            "type": device.get("type", "unknown"),
            "addr": device.get("addr", ""),
            "channel": device.get("channel", ""),
            "freq": device.get("freq", ""),
            "driver": device.get("driver", "netlink"),
            "raw": json.dumps(response)[:4000]
        }

    def hop_start(self, iface, channels, dwell, config):
        return self.call("hop_start", {"iface": iface, "channels": channels, "dwell": dwell})

    def hop_stop(self):
        return self.call("hop_stop", {})


def get_backend(args, config):
    name = args.get("backend") or config.get("driver_backend", "iw")
    if name == "iw":
        return IwBackend(config)
    if name == "ubus":
        return UbusBackend(config)
    if name == "netlink":
        return NetlinkBackend(config)
    raise ValueError("Unknown driver backend: " + str(name))


def load_captures():
    value = read_json(CAPTURE_INDEX, [])
    return value if isinstance(value, list) else []


def save_captures(items):
    write_json(CAPTURE_INDEX, items)


def capture_size(item):
    prefix = item.get("prefix", "")
    total = 0
    for path in (Path(prefix).parent.glob(Path(prefix).name + "*") if prefix else []):
        if path.is_file():
            total += path.stat().st_size
    return total


def capture_view(item):
    view = dict(item)
    view["size"] = capture_size(item)
    return view


def resolve_capture(items, ident):
    if not items:
        return None
    if not ident or ident == "latest":
        running = [item for item in items if item.get("running")]
        return running[-1] if running else items[-1]
    for item in items:
        if item.get("id") == ident or item.get("path") == ident:
            return item
    return None


def stop_capture_by_id(capture_id):
    items = load_captures()
    for item in items:
        if item.get("id") == capture_id and item.get("running"):
            try:
                os.kill(int(item["pid"]), signal.SIGTERM)
            except Exception:
                pass
            item["running"] = False
    save_captures(items)


def parse_channels(value):
    if isinstance(value, list):
        parts = [str(part) for part in value]
    else:
        parts = str(value).split(",")
    channels = [coerce_int(part.strip(), 0, 1, 196) for part in parts if part.strip()]
    if not channels:
        raise ValueError("No channels provided")
    return channels


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def start_hopper(iface, channels, dwell, backend_name, config):
    if not safe_iface(iface):
        raise ValueError("Invalid interface")
    channels = parse_channels(channels)
    dwell = coerce_float(dwell, 2.0, 0.2)
    pidfile = STATE_DIR / "hop.pid"
    if pidfile.exists() and pid_alive(int(pidfile.read_text().strip() or 0)):
        raise RuntimeError("Channel hopper is already running")
    log = open(STATE_DIR / "hop.log", "wb")
    argv = [
        sys.executable,
        str(Path(__file__).resolve()),
        "hop-worker",
        iface,
        ",".join(str(channel) for channel in channels),
        str(dwell),
        backend_name,
        str(CONFIG_PATH)
    ]
    process = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    pidfile.write_text(str(process.pid))
    return {"pid": process.pid, "iface": iface, "channels": channels, "dwell": dwell}


def stop_hopper():
    pidfile = STATE_DIR / "hop.pid"
    if not pidfile.exists():
        return {"stopped": False}
    pid = int(pidfile.read_text().strip() or 0)
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass
    if pidfile.exists():
        pidfile.unlink()
    return {"stopped": True}


def hop_worker(iface, channels, dwell, backend_name, config_path):
    os.environ["WLANCTL_CONFIG"] = config_path
    config = load_config()
    backend = get_backend({"backend": backend_name}, config)
    try:
        while True:
            for channel in channels:
                backend.set_channel(iface, channel, "HT20")
                time.sleep(dwell)
    except KeyboardInterrupt:
        pass


def action_doctor(args, config):
    ensure_dirs()
    versions = run_command([sys.executable, "--version"], check=False).stdout.strip()
    return {
        "python": versions,
        "root": str(ROOT),
        "backend": config.get("driver_backend", "iw"),
        "tools": sorted(tool_registry().keys()),
        "config": str(CONFIG_PATH)
    }


def action_status(args, config):
    ensure_dirs()
    backend = get_backend(args, config)
    iface = args.get("iface") or config.get("iface") or "wlan1"
    if not safe_iface(iface):
        raise ValueError("Invalid interface")
    return {
        "backend": backend.name,
        "device": backend.info(iface),
        "tools": sorted(tool_registry().keys()),
        "capture_count": len(load_captures())
    }


def action_set_monitor(args, config):
    backend = get_backend(args, config)
    iface = args.get("iface") or config.get("iface") or "wlan1"
    enabled = coerce_bool(args.get("enabled", True))
    channel = coerce_int(args.get("channel", 0), 0, 0, 196)
    band = str(args.get("band") or "HT20")
    if band and not safe_arg(band):
        raise ValueError("Invalid channel width")
    backend.set_monitor(iface, enabled, channel, band)
    return backend.info(iface)


def action_capture_start(args, config):
    ensure_dirs()
    iface = args.get("iface") or config.get("iface") or "wlan1"
    if not safe_iface(iface):
        raise ValueError("Invalid interface")
    channel = coerce_int(args.get("channel", 6), 6, 1, 196)
    bssid = str(args.get("bssid") or "").strip()
    if bssid:
        bssid = validate_bssid(bssid)
    duration = coerce_int(args.get("duration", 0), 0, 0, 86400)
    capture_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    prefix = str(CAPTURES_DIR / capture_id)
    log = open(CAPTURES_DIR / (capture_id + ".log"), "wb")
    argv = [tool_path("airodump-ng"), "-w", prefix, "--channel", str(channel), iface]
    if bssid:
        argv += ["--bssid", bssid]
    process = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    item = {
        "id": capture_id,
        "path": prefix + "-01.cap",
        "prefix": prefix,
        "pid": process.pid,
        "running": True,
        "started": datetime.now(timezone.utc).isoformat(),
        "channel": channel,
        "bssid": bssid
    }
    items = load_captures()
    items.append(item)
    save_captures(items)
    if duration > 0:
        threading.Timer(duration, stop_capture_by_id, args=(capture_id,)).start()
    return capture_view(item)


def action_capture_stop(args, config):
    items = load_captures()
    item = resolve_capture(items, str(args.get("id") or "latest"))
    if not item:
        raise RuntimeError("Capture not found")
    stop_capture_by_id(item["id"])
    return capture_view(resolve_capture(load_captures(), item["id"]) or item)


def action_capture_list(args, config):
    ensure_dirs()
    items = [capture_view(item) for item in load_captures()]
    return {"captures": items}


def action_capture_info(args, config):
    items = load_captures()
    item = resolve_capture(items, str(args.get("id") or "latest"))
    if not item:
        raise RuntimeError("Capture not found")
    return capture_view(item)


def action_capture_remove(args, config):
    items = load_captures()
    item = resolve_capture(items, str(args.get("id") or "latest"))
    if not item:
        raise RuntimeError("Capture not found")
    prefix = Path(item.get("prefix", ""))
    if prefix.parent == CAPTURES_DIR:
        for path in CAPTURES_DIR.glob(prefix.name + "*"):
            if path.is_file():
                path.unlink()
    save_captures([entry for entry in items if entry.get("id") != item.get("id")])
    return {"removed": item.get("id")}


def action_deploy_tool(args, config):
    ensure_dirs()
    name = str(args.get("name") or "").strip()
    if not safe_name(name):
        raise ValueError("Invalid tool name")
    staging = str(args.get("staging") or "")
    if not staging.startswith("/tmp/wlanctl-upload/"):
        raise ValueError("Invalid staging path")
    data = Path(staging).read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    expected = str(args.get("sha256") or "").lower()
    if expected and expected != actual:
        raise RuntimeError("Checksum mismatch")
    destination = TOOLS_DIR / name
    destination.write_bytes(data)
    destination.chmod(0o755)
    registry = tool_registry()
    registry[name] = {"path": str(destination), "sha256": actual}
    write_registry(registry)
    if Path(staging).exists():
        Path(staging).unlink()
    return {"name": name, "path": str(destination), "sha256": actual}


def action_run_tool(args, config):
    name = str(args.get("tool") or "").strip()
    if not safe_name(name):
        raise ValueError("Invalid tool name")
    path = tool_path(name)
    raw = args.get("argv", "[]")
    if isinstance(raw, str):
        try:
            values = json.loads(raw)
        except Exception:
            raise ValueError("argv must be a JSON array")
    else:
        values = raw
    if not isinstance(values, list):
        raise ValueError("argv must be a JSON array")
    clean = []
    for value in values:
        text = str(value)
        if not safe_arg(text):
            raise ValueError("Unsafe argument: " + text[:80])
        clean.append(text)
    timeout = coerce_int(args.get("timeout", 30), 30, 1, 3600)
    result = run_command([path] + clean, timeout=timeout, check=False)
    return {
        "tool": name,
        "exit": result.returncode,
        "stdout": result.stdout[:16000],
        "stderr": result.stderr[:16000]
    }


def action_inject_test(args, config):
    if not coerce_bool(args.get("authorized", False), False):
        raise RuntimeError("Authorization confirmation is required")
    attack = str(args.get("attack") or "deauth").strip()
    if attack not in ("deauth", "fakeauth", "arpreplay"):
        raise ValueError("Unsupported injection test")
    bssid = validate_bssid(args.get("bssid"))
    iface = args.get("iface") or config.get("iface") or "wlan1"
    if not safe_iface(iface):
        raise ValueError("Invalid interface")
    count = coerce_int(args.get("count", 10), 10, 1, 1000)
    argv = [tool_path("aireplay-ng")]
    if attack == "deauth":
        argv += ["-0", str(count), "-a", bssid]
        client = str(args.get("client") or "").strip()
        if client:
            argv += ["-c", validate_bssid(client)]
    elif attack == "fakeauth":
        argv += ["-1", str(count), "-a", bssid]
    else:
        argv += ["-3", "-b", bssid]
    argv.append(iface)
    result = run_command(argv, timeout=90, check=False)
    return {
        "attack": attack,
        "bssid": bssid,
        "exit": result.returncode,
        "stdout": result.stdout[:16000],
        "stderr": result.stderr[:16000]
    }


def action_hop_start(args, config):
    backend = get_backend(args, config)
    iface = args.get("iface") or config.get("iface") or "wlan1"
    return backend.hop_start(
        iface,
        args.get("channels") or "1,6,11",
        args.get("dwell") or 2,
        config
    )


def action_hop_stop(args, config):
    backend = get_backend(args, config)
    return backend.hop_stop()


ACTIONS = {
    "doctor": action_doctor,
    "status": action_status,
    "set_monitor": action_set_monitor,
    "capture_start": action_capture_start,
    "capture_stop": action_capture_stop,
    "capture_list": action_capture_list,
    "capture_info": action_capture_info,
    "capture_remove": action_capture_remove,
    "deploy_tool": action_deploy_tool,
    "run_tool": action_run_tool,
    "inject_test": action_inject_test,
    "hop_start": action_hop_start,
    "hop_stop": action_hop_stop
}


def b64url_decode(value):
    value += "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value.encode()).decode()


def handle_request(raw):
    request_id = ""
    try:
        request = json.loads(b64url_decode(raw))
        request_id = str(request.get("id", ""))
        if request.get("v") != 1:
            raise ValueError("Unsupported protocol version")
        action = str(request.get("action") or "")
        args = request.get("args") or {}
        if not isinstance(args, dict):
            raise ValueError("args must be an object")
        handler = ACTIONS.get(action)
        if not handler:
            raise ValueError("Unknown action: " + action)
        response = {
            "v": 1,
            "id": request_id,
            "ok": True,
            "data": handler(args, load_config()),
            "error": ""
        }
    except Exception as error:
        response = {
            "v": 1,
            "id": request_id,
            "ok": False,
            "data": {},
            "error": str(error)
        }
    print(json.dumps(response))


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    request_parser = sub.add_parser("request")
    request_parser.add_argument("payload")
    sub.add_parser("doctor")
    worker = sub.add_parser("hop-worker")
    worker.add_argument("iface")
    worker.add_argument("channels")
    worker.add_argument("dwell")
    worker.add_argument("backend")
    worker.add_argument("config")
    args = parser.parse_args()

    ensure_dirs()
    if args.command == "request":
        handle_request(args.payload)
    elif args.command == "doctor":
        print(json.dumps(action_doctor({}, load_config())))
    elif args.command == "hop-worker":
        hop_worker(args.iface, parse_channels(args.channels), coerce_float(args.dwell, 2.0), args.backend, args.config)


if __name__ == "__main__":
    main()
