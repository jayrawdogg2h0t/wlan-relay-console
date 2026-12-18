#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

DEFAULT_CONFIG = Path(
    os.environ.get(
        "WLANCTL_TERMUX_CONFIG",
        str(Path.home() / ".config" / "wlanctl" / "config.json")
    )
)


class CliError(Exception):
    pass


def load_config(path=None):
    config_path = Path(path).expanduser() if path else DEFAULT_CONFIG
    config = {
        "host": "",
        "port": 22,
        "user": "root",
        "iface": "wlan1",
        "agent": "/opt/wlanctl/agent.py",
        "python": "python3",
        "identity": "",
        "ssh_options": [],
        "captures_root": "/opt/wlanctl/captures"
    }
    if config_path.exists():
        try:
            config.update(json.loads(config_path.read_text()))
        except Exception as error:
            raise CliError("Invalid config: " + str(error))
    env = {
        "host": "WLANCTL_HOST",
        "port": "WLANCTL_PORT",
        "user": "WLANCTL_USER",
        "iface": "WLANCTL_IFACE",
        "agent": "WLANCTL_AGENT",
        "python": "WLANCTL_PYTHON",
        "identity": "WLANCTL_IDENTITY"
    }
    for key, name in env.items():
        if name in os.environ and os.environ[name] != "":
            config[key] = os.environ[name]
    config["port"] = int(config["port"])
    return config


def safe_name(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value))


def safe_program(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_./-]{1,160}", value))


def tool_name_from_file(filename, suffix):
    name = filename
    if suffix and name.endswith(suffix):
        name = name[:-len(suffix)]
    return name


def encode_request(action, args):
    request = {
        "v": 1,
        "id": uuid.uuid4().hex,
        "action": action,
        "args": args
    }
    raw = json.dumps(request, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode()


def parse_response(stdout, stderr, exit_code):
    start = stdout.find("{")
    end = stdout.rfind("}")
    if start < 0 or end <= start:
        raise CliError(
            "Relay returned no JSON (exit " + str(exit_code) + "). " +
            (stderr or stdout).strip()[:1000]
        )
    try:
        return json.loads(stdout[start:end + 1])
    except Exception as error:
        raise CliError("Could not parse relay response: " + str(error))


def ssh_base(config):
    if not config.get("host"):
        raise CliError("Set host with --host, config, or WLANCTL_HOST")
    command = [
        "ssh",
        "-p", str(config["port"]),
        "-o", "BatchMode=no"
    ]
    identity = config.get("identity")
    if identity:
        command += ["-i", str(Path(identity).expanduser())]
    for option in config.get("ssh_options", []):
        command += ["-o", option]
    command.append(config["user"] + "@" + config["host"])
    return command


def scp_base(config):
    if not config.get("host"):
        raise CliError("Set host with --host, config, or WLANCTL_HOST")
    command = [
        "scp",
        "-P", str(config["port"]),
        "-o", "BatchMode=no"
    ]
    identity = config.get("identity")
    if identity:
        command += ["-i", str(Path(identity).expanduser())]
    for option in config.get("ssh_options", []):
        command += ["-o", option]
    return command


def request(config, action, args=None):
    args = dict(args or {})
    if config.get("iface") and "iface" not in args:
        args["iface"] = config["iface"]
    if not safe_program(config.get("agent", "")):
        raise CliError("Invalid agent path")
    if not safe_program(config.get("python", "python3")):
        raise CliError("Invalid python path")
    payload = encode_request(action, args)
    remote_command = config["python"] + " -u " + config["agent"] + " request " + payload
    command = ssh_base(config) + [remote_command]
    result = subprocess.run(command, text=True, capture_output=True)
    response = parse_response(result.stdout, result.stderr, result.returncode)
    if not response.get("ok"):
        raise CliError(response.get("error") or "Relay action failed")
    return response.get("data", {})


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def upload(config, local_path, name):
    local = Path(local_path).expanduser()
    if not local.is_file():
        raise CliError("File not found: " + str(local))
    if not safe_name(name):
        raise CliError("Invalid tool name")
    request(config, "doctor", {})
    remote = "/tmp/wlanctl-upload/" + uuid.uuid4().hex + "-" + name
    target = config["user"] + "@" + config["host"] + ":" + remote
    command = scp_base(config) + [str(local), target]
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode != 0:
        raise CliError((result.stderr or result.stdout).strip()[:2000])
    return remote, sha256_file(local)


def download(config, remote_path, destination):
    root = config.get("captures_root", "")
    if not root or not remote_path.startswith(root.rstrip("/") + "/"):
        raise CliError("Refusing to download outside captures root")
    local = Path(destination).expanduser()
    local.parent.mkdir(parents=True, exist_ok=True)
    source = config["user"] + "@" + config["host"] + ":" + remote_path
    command = scp_base(config) + [source, str(local)]
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode != 0:
        raise CliError((result.stderr or result.stdout).strip()[:2000])
    return str(local)


def strip_remainder(values):
    result = list(values or [])
    if result and result[0] == "--":
        result.pop(0)
    return result


def build_config(namespace):
    config = load_config(getattr(namespace, "config", None))
    overrides = {
        "host": getattr(namespace, "host", None),
        "user": getattr(namespace, "user", None),
        "agent": getattr(namespace, "agent", None),
        "python": getattr(namespace, "python", None),
        "identity": getattr(namespace, "identity", None)
    }
    for key, value in overrides.items():
        if value:
            config[key] = value
    port = getattr(namespace, "port", None)
    if port:
        config["port"] = port
    iface = getattr(namespace, "iface", None)
    if iface:
        config["iface"] = iface
    extra = getattr(namespace, "ssh_opt", None)
    if extra:
        config["ssh_options"] = list(config.get("ssh_options", [])) + list(extra)
    return config


def add_common(parser):
    parser.add_argument("--config")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--user")
    parser.add_argument("--iface")
    parser.add_argument("--agent")
    parser.add_argument("--python")
    parser.add_argument("--identity")
    parser.add_argument("--ssh-opt", action="append", default=[])


def build_parser():
    parser = argparse.ArgumentParser(prog="wlanctl")
    add_common(parser)
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("doctor", help="Probe relay agent and registered tools")

    commands.add_parser("status", help="Show interface and relay status")

    monitor = commands.add_parser("monitor", help="Set monitor mode")
    monitor.add_argument("--on", dest="enabled", action="store_true", default=True)
    monitor.add_argument("--off", dest="enabled", action="store_false")
    monitor.add_argument("--channel", type=int, default=6)
    monitor.add_argument("--band", default="HT20")

    capture = commands.add_parser("capture", help="Capture operations")
    capture_commands = capture.add_subparsers(dest="capture_command", required=True)

    capture_start = capture_commands.add_parser("start")
    capture_start.add_argument("--channel", type=int, default=6)
    capture_start.add_argument("--bssid", default="")
    capture_start.add_argument("--duration", type=int, default=0)

    capture_stop = capture_commands.add_parser("stop")
    capture_stop.add_argument("--id", default="latest")

    capture_commands.add_parser("list")

    capture_info = capture_commands.add_parser("info")
    capture_info.add_argument("--id", default="latest")

    capture_export = capture_commands.add_parser("export")
    capture_export.add_argument("--id", default="latest")
    capture_export.add_argument("--out", required=True)

    capture_remove = capture_commands.add_parser("remove")
    capture_remove.add_argument("--id", required=True)

    hop = commands.add_parser("hop", help="Channel hopping")
    hop_commands = hop.add_subparsers(dest="hop_command", required=True)
    hop_start = hop_commands.add_parser("start")
    hop_start.add_argument("--channels", default="1,6,11")
    hop_start.add_argument("--dwell", type=float, default=2.0)
    hop_commands.add_parser("stop")

    inject = commands.add_parser("inject", help="Authorized injection tests")
    inject_commands = inject.add_subparsers(dest="attack", required=True)
    for attack in ("deauth", "fakeauth", "arpreplay"):
        item = inject_commands.add_parser(attack)
        item.add_argument("--bssid", required=True)
        item.add_argument("--client")
        item.add_argument("--count", type=int, default=10)
        item.add_argument("--yes", action="store_true", help="Confirm authorization")

    deploy = commands.add_parser("deploy", help="Upload and register a binary")
    deploy.add_argument("binary")
    deploy.add_argument("--name", required=True)

    run = commands.add_parser("run", help="Run a registered binary")
    run.add_argument("tool")
    run.add_argument("--argv", default="[]", help="JSON array of arguments")
    run.add_argument("--timeout", type=int, default=30)

    execute = commands.add_parser("exec", help="Upload, register, and run a binary with argv")
    execute.add_argument("binary")
    execute.add_argument("--name", default="local-tool")
    execute.add_argument("--timeout", type=int, default=30)
    execute.add_argument("--argv-json", help="JSON array of arguments instead of positional argv")
    execute.add_argument("argv", nargs="*")

    sync = commands.add_parser("sync-tools", help="Deploy th3enforcer binaries to the relay")
    sync.add_argument("--bin-dir", default="${PREFIX:-/data/data/com.termux/files/usr}/lib/th3enforcer/bin")
    sync.add_argument("--suffix", default="-android-arm64")

    return parser


def dispatch(namespace, config):
    command = namespace.command

    if command == "doctor":
        return request(config, "doctor", {})

    if command == "status":
        return request(config, "status", {})

    if command == "monitor":
        args = {"enabled": namespace.enabled}
        if namespace.enabled:
            args["channel"] = namespace.channel
            args["band"] = namespace.band
        return request(config, "set_monitor", args)

    if command == "capture":
        sub = namespace.capture_command
        if sub == "start":
            return request(config, "capture_start", {
                "channel": namespace.channel,
                "bssid": namespace.bssid,
                "duration": namespace.duration
            })
        if sub == "stop":
            return request(config, "capture_stop", {"id": namespace.id})
        if sub == "list":
            return request(config, "capture_list", {})
        if sub == "info":
            return request(config, "capture_info", {"id": namespace.id})
        if sub == "remove":
            return request(config, "capture_remove", {"id": namespace.id})
        if sub == "export":
            info = request(config, "capture_info", {"id": namespace.id})
            path = info.get("path", "")
            if not path:
                raise CliError("Capture has no path")
            local = download(config, path, namespace.out)
            return {"local": local, "remote": path, "size": info.get("size", 0)}

    if command == "hop":
        if namespace.hop_command == "start":
            return request(config, "hop_start", {
                "channels": namespace.channels,
                "dwell": namespace.dwell
            })
        return request(config, "hop_stop", {})

    if command == "inject":
        if not namespace.yes:
            raise CliError("Pass --yes to confirm authorization")
        args = {
            "attack": namespace.attack,
            "bssid": namespace.bssid,
            "count": namespace.count,
            "authorized": True
        }
        if namespace.client:
            args["client"] = namespace.client
        return request(config, "inject_test", args)

    if command == "deploy":
        remote, digest = upload(config, namespace.binary, namespace.name)
        return request(config, "deploy_tool", {
            "name": namespace.name,
            "staging": remote,
            "sha256": digest
        })

    if command == "run":
        try:
            values = json.loads(namespace.argv)
        except Exception as error:
            raise CliError("Invalid --argv JSON: " + str(error))
        if not isinstance(values, list):
            raise CliError("--argv must be a JSON array")
        return request(config, "run_tool", {
            "tool": namespace.tool,
            "argv": json.dumps(values),
            "timeout": namespace.timeout
        })

    if command == "exec":
        if not safe_name(namespace.name):
            raise CliError("Invalid tool name")
        if namespace.argv_json:
            try:
                values = json.loads(namespace.argv_json)
            except Exception as error:
                raise CliError("Invalid --argv-json: " + str(error))
            if not isinstance(values, list):
                raise CliError("--argv-json must be a JSON array")
            argv = values
        else:
            argv = strip_remainder(namespace.argv)
        remote, digest = upload(config, namespace.binary, namespace.name)
        request(config, "deploy_tool", {
            "name": namespace.name,
            "staging": remote,
            "sha256": digest
        })
        return request(config, "run_tool", {
            "tool": namespace.name,
            "argv": json.dumps(argv),
            "timeout": namespace.timeout
        })

    if command == "sync-tools":
        bin_dir = Path(os.path.expandvars(namespace.bin_dir)).expanduser()
        if not bin_dir.is_dir():
            raise CliError("Binary directory not found: " + str(bin_dir))
        deployed = []
        for path in sorted(bin_dir.iterdir()):
            if not path.is_file() or not (path.stat().st_mode & 0o111):
                continue
            name = tool_name_from_file(path.name, namespace.suffix)
            if not safe_name(name):
                continue
            remote, digest = upload(config, path, name)
            request(config, "deploy_tool", {
                "name": name,
                "staging": remote,
                "sha256": digest
            })
            deployed.append({"tool": name, "sha256": digest})
        return {"deployed": deployed}

    raise CliError("Unknown command: " + str(command))


def main(argv=None):
    parser = build_parser()
    namespace = parser.parse_args(argv)
    config = build_config(namespace)
    try:
        data = dispatch(namespace, config)
    except CliError as error:
        print("error: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(data, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
