#!/usr/bin/python3

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path


DEFAULT_ENV_FILE = "/etc/amp-port-sync.env"
DEFAULT_ADS_URL = "http://127.0.0.1:8088"
ADS_URL = DEFAULT_ADS_URL
POLL_SECONDS = 10
LEASE_SECONDS = 900
REFRESH_THRESHOLD_SECONDS = 600
ADD_ARGS = [
    "upnpc",
    "-e",
    "AMP-LIVE:TF2-Test01:game",
    "-a",
    "192.168.178.19",
    "27015",
    "27015",
    "UDP",
    str(LEASE_SECONDS),
]
DELETE_ARGS = ["upnpc", "-d", "27015", "UDP"]

# Small explicit policy/config table. Add later instances and approved ports here.
INSTANCES = [
    {
        "name": "TF2-Test01",
        "ports": [
            {
                "protocol": "UDP",
                "external_port": 27015,
                "internal_address": "192.168.178.19",
                "internal_port": 27015,
                "description": "AMP-LIVE:TF2-Test01:game",
            }
        ],
    }
]


def read_env_file(path):
    values = {}
    env_path = Path(path)
    try:
        if not env_path.is_file():
            raise RuntimeError("credential environment file is missing")
        mode = env_path.stat().st_mode & 0o777
        if mode != 0o600:
            raise RuntimeError("credential environment file must have mode 0600")
        text = env_path.read_bytes().decode("utf-8")
    except PermissionError as exc:
        raise RuntimeError("credential environment file is inaccessible") from exc
    except OSError as exc:
        raise RuntimeError("credential environment file could not be read") from exc
    except UnicodeDecodeError as exc:
        raise RuntimeError("credential environment file must be UTF-8") from exc
    if "\r" in text:
        raise RuntimeError("credential environment file contains a CR newline")

    lines = [
        (line_number, line)
        for line_number, line in enumerate(text.split("\n"), 1)
        if line != "" and not line.startswith("#")
    ]
    allowed_keys = {"AMP_PORT_SYNC_USERNAME", "AMP_PORT_SYNC_PASSWORD", "AMP_ADS_URL"}

    password_line = None
    seen_keys = set()
    for line_number, line in lines:
        if "=" not in line:
            raise RuntimeError("invalid credential environment line {}".format(line_number))
        key, value = line.split("=", 1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise RuntimeError("invalid credential environment key on line {}".format(line_number))
        if key not in allowed_keys:
            raise RuntimeError("unexpected credential environment key on line {}".format(line_number))
        if key in seen_keys:
            raise RuntimeError("duplicate credential environment key on line {}".format(line_number))
        seen_keys.add(key)
        if key == "AMP_PORT_SYNC_PASSWORD":
            password_line = line_number
        values[key] = value

    if password_line is not None:
        password_position = next(
            index for index, (line_number, _) in enumerate(lines)
            if line_number == password_line
        )
        if password_position != len(lines) - 1:
            raise RuntimeError("AMP_PORT_SYNC_PASSWORD must be the last environment entry")

    required = ("AMP_PORT_SYNC_USERNAME", "AMP_PORT_SYNC_PASSWORD")
    missing = [key for key in required if not values.get(key)]
    if missing:
        raise RuntimeError("missing credential environment values: {}".format(", ".join(missing)))
    return values


def validate_ads_url(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https" and parsed.hostname:
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise RuntimeError("AMP_ADS_URL must not contain credentials or query/fragment components")
        return url
    if url == "http://127.0.0.1:8088":
        return url
    raise RuntimeError("AMP_ADS_URL must be HTTPS or http://127.0.0.1:8088")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def amp_request(session_id, method, payload):
    url = ADS_URL + "/API/" + method
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if session_id:
        headers["Authorization"] = "Bearer " + session_id

    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=5) as response:
            raw_bytes = response.read()
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        raise RuntimeError("AMP API/network error: {}".format(exc)) from exc

    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError("AMP API returned invalid UTF-8") from exc

    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("AMP API returned invalid JSON") from exc


def find_keys(value, wanted_keys):
    found = {}
    if isinstance(value, dict):
        for key, child in value.items():
            lowered = str(key).lower()
            if lowered in wanted_keys:
                found[lowered] = child
            found.update(find_keys(child, wanted_keys))
    elif isinstance(value, list):
        for child in value:
            found.update(find_keys(child, wanted_keys))
    return found


def login(username, password):
    login_result = amp_request(
        None,
        "Core/Login",
        {"username": username, "password": password, "token": "", "rememberMe": False},
    )
    keys = find_keys(login_result, {"sessionid", "session", "token"})
    session_id = keys.get("sessionid") or keys.get("session") or keys.get("token")
    if not isinstance(session_id, str) or not session_id:
        raise RuntimeError("Core/Login did not return a usable session")
    return session_id


def get_instances(session_id):
    result = amp_request(session_id, "ADSModule/GetInstances", {})
    return parse_instance_response(result)


def parse_instance_response(result):
    # AMP can wrap this API method in a result object; the real instances
    # remain in target-group dictionaries under AvailableInstances.
    if isinstance(result, dict):
        if "result" in result:
            result = result["result"]
        elif "instances" in result:
            result = result["instances"]
        else:
            raise RuntimeError(
                "ADSModule/GetInstances malformed: expected a top-level array"
            )

    if not isinstance(result, list):
        raise RuntimeError("ADSModule/GetInstances returned an unexpected shape")

    nested_instances = []
    for target_index, target in enumerate(result):
        if not isinstance(target, dict):
            raise RuntimeError(
                "ADSModule/GetInstances malformed: target group {} is not an object"
                .format(target_index)
            )
        if "AvailableInstances" not in target:
            raise RuntimeError(
                "ADSModule/GetInstances malformed: target group {} missing AvailableInstances"
                .format(target_index)
            )
        available = target["AvailableInstances"]
        if not isinstance(available, list):
            raise RuntimeError(
                "ADSModule/GetInstances malformed: target group {} AvailableInstances is not an array"
                .format(target_index)
            )
        for instance_index, instance in enumerate(available):
            if not isinstance(instance, dict):
                raise RuntimeError(
                    "ADSModule/GetInstances malformed: instance {} in target group {} is not an object"
                    .format(instance_index, target_index)
                )
            nested_instances.append(instance)
    return nested_instances


def instance_name(instance):
    if isinstance(instance, dict) and isinstance(instance.get("InstanceName"), str):
        return instance["InstanceName"]
    return ""


def find_named_instance(instances, name):
    matches = []
    for instance in instances:
        if instance_name(instance) == name:
            matches.append(instance)
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise RuntimeError("instance not found: {}".format(name))
    raise RuntimeError("ambiguous instance name: {}".format(name))


def get_application_state(instance):
    app_state = instance.get("AppState")
    running = instance.get("Running")
    if isinstance(app_state, bool):
        app_state = None
    elif isinstance(app_state, float) and app_state.is_integer():
        app_state = int(app_state)
    elif isinstance(app_state, str):
        if re.fullmatch(r"[0-9]+", app_state.strip()):
            app_state = int(app_state.strip())
        else:
            app_state = None
    elif not isinstance(app_state, int):
        app_state = None
    if not isinstance(running, bool):
        running = None
    return app_state, running


def parse_upnpc_list(output):
    mappings = []
    header_seen = any(
        re.search(r"\bi\s+protocol\s+exPort", line, re.IGNORECASE)
        for line in output.splitlines()
    )
    line_re = re.compile(
        r"^\s*\d+\s+(TCP|UDP)\s+(\d+)->([0-9.]+):(\d+)\s+'([^']*)'\s+'[^']*'\s*(\d+)"
    )
    for line in output.splitlines():
        match = line_re.match(line)
        if not match:
            continue
        mappings.append(
            {
                "protocol": match.group(1),
                "external_port": int(match.group(2)),
                "internal_address": match.group(3),
                "internal_port": int(match.group(4)),
                "description": match.group(5),
                "lease_seconds": int(match.group(6)),
            }
        )
    if not header_seen:
        raise RuntimeError("upnpc -l output did not contain a recognizable mapping table")
    return mappings


def inspect_upnp():
    try:
        completed = subprocess.run(
            ["upnpc", "-l"],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("unable to inspect UPnP with upnpc -l: {}".format(exc)) from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError("upnpc -l failed: {}".format(detail))
    return parse_upnpc_list(completed.stdout)


def set_mapping_desired(policy, app_state, running, stopped_counts):
    name = policy["name"]
    count = stopped_counts[name]

    if app_state in (10, 20, 30, 45, 50):
        stopped_counts[name] = 0
        policy["desired_state"] = True
        return True, "APP_STATES", count

    if app_state == 40:
        previous = policy["desired_state"]
        if previous is None:
            return None, "STOPPING_RETAIN_UNKNOWN", count
        return previous, "STOPPING_RETAIN_PREVIOUS", count

    if app_state == 0:
        count += 1
        stopped_counts[name] = count
        if count >= 3:
            policy["desired_state"] = False
            return False, "STOPPED_DEBOUNCED_3", count
        policy["desired_state"] = policy["desired_state"]
        return policy["desired_state"], "STOPPED_DEBOUNCE_{}".format(count), count

    return None, "UNKNOWN_STATE_NO_STOP_INFERENCE", count


def observed_for_port(mappings, port):
    exact = [
        mapping
        for mapping in mappings
        if mapping["protocol"] == port["protocol"]
        and mapping["external_port"] == port["external_port"]
        and mapping["internal_address"] == port["internal_address"]
        and mapping["internal_port"] == port["internal_port"]
        and mapping["description"] == port["description"]
    ]
    prefix_owned = [
        mapping
        for mapping in mappings
        if mapping["protocol"] == port["protocol"]
        and mapping["external_port"] == port["external_port"]
        and mapping["description"].startswith("AMP-LIVE:")
    ]
    all_at_external = [
        mapping
        for mapping in mappings
        if mapping["protocol"] == port["protocol"]
        and mapping["external_port"] == port["external_port"]
    ]
    return exact, prefix_owned, all_at_external


def operation_for_port(port, desired, mappings, policy_reason=None, live=False):
    exact, prefix_owned, all_at_external = observed_for_port(mappings, port)

    if exact:
        observed = "OWNED_EXACT"
    elif prefix_owned:
        observed = "OWNED_MISMATCH"
    elif all_at_external:
        observed = "FOREIGN_OR_OTHER_CONFLICT"
    else:
        observed = "NONE"

    if len(all_at_external) > 1:
        return observed, "NO_ACTION_CONFLICT_MULTIPLE_EXTERNAL_MAPPINGS"
    if all_at_external and not exact:
        return observed, "NO_ACTION_CONFLICT_FOREIGN_MAPPING"
    if policy_reason and policy_reason.startswith("STOPPED_DEBOUNCE_"):
        return observed, "NO_ACTION_STOPPED_DEBOUNCE"
    if desired is None:
        return observed, "NO_ACTION_UNKNOWN_OR_ERROR"
    if desired is True:
        if exact:
            lease_seconds = exact[0].get("lease_seconds")
            if isinstance(lease_seconds, int) and lease_seconds <= REFRESH_THRESHOLD_SECONDS:
                return observed, "WOULD_REFRESH"
            if isinstance(lease_seconds, int):
                return observed, "REFRESH_NOT_YET_DUE"
            return observed, "NOOP_MAPPING_ALREADY_PRESENT_LEASE_UNKNOWN"
        if prefix_owned:
            return observed, "NO_ACTION_CONFLICT_OWNED_MISMATCH"
        return observed, "WOULD_ADD_UDP_PORT_MAP"
    if exact:
        return observed, "WOULD_REMOVE_OWNED_MAPPING"
    return observed, "NOOP_MAPPING_ABSENT"


def default_command_runner(args):
    try:
        completed = subprocess.run(
            args,
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return completed.returncode
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def exact_mapping_present(port, mappings):
    exact, _, _ = observed_for_port(mappings, port)
    return len(exact) == 1


def execute_add(port, command_runner):
    try:
        fresh = inspect_upnp()
    except RuntimeError:
        return "ADD_UNVERIFIED"
    exact, _, all_at_external = observed_for_port(fresh, port)
    if exact:
        return "NO_ACTION_ALREADY_EXACT"
    if all_at_external:
        return "NO_ACTION_CONFLICT_FOREIGN_MAPPING"
    status = command_runner(list(ADD_ARGS))
    if status != 0:
        return "ADD_FAILED"
    try:
        verified = inspect_upnp()
    except RuntimeError:
        return "ADD_UNVERIFIED"
    if exact_mapping_present(port, verified):
        return "ADD_SUCCEEDED_VERIFIED"
    return "ADD_UNVERIFIED"


def execute_refresh(port, command_runner):
    try:
        fresh = inspect_upnp()
    except RuntimeError:
        return "REFRESH_UNVERIFIED"
    if not exact_mapping_present(port, fresh):
        return "NO_ACTION_NOT_EXACTLY_OWNED"
    status = command_runner(list(ADD_ARGS))
    if status != 0:
        return "REFRESH_FAILED"
    try:
        verified = inspect_upnp()
    except RuntimeError:
        return "REFRESH_UNVERIFIED"
    if exact_mapping_present(port, verified):
        return "REFRESH_SUCCEEDED_VERIFIED"
    return "REFRESH_UNVERIFIED"


def execute_delete(port, command_runner):
    try:
        fresh = inspect_upnp()
    except RuntimeError:
        return "DELETE_UNVERIFIED"
    if not exact_mapping_present(port, fresh):
        return "NO_ACTION_NOT_EXACTLY_OWNED"
    status = command_runner(list(DELETE_ARGS))
    if status != 0:
        return "DELETE_FAILED"
    try:
        verified = inspect_upnp()
    except RuntimeError:
        return "DELETE_UNVERIFIED"
    if not exact_mapping_present(port, verified):
        return "DELETE_SUCCEEDED_VERIFIED"
    return "DELETE_UNVERIFIED"


def iso_timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def poll_once(session_id, stopped_counts, live=False, command_runner=default_command_runner):
    timestamp = iso_timestamp()
    try:
        instances = get_instances(session_id)
    except RuntimeError as exc:
        print(
            "{} mode={} instance={} ERROR={} desired=mapping_retained previous=unknown "
            "observed=NOT_POLLED operation=NO_ACTION_API_OR_NETWORK_ERROR".format(
                timestamp, "LIVE" if live else "DRY-RUN", "TF2-Test01", exc
            )
        )
        return

    try:
        mappings = inspect_upnp()
    except RuntimeError as exc:
        print(
            "{} mode={} instance={} AMP_ERROR=none UPnP_ERROR={} "
            "operation=NO_ACTION_UPNP_INSPECTION_ERROR".format(
                timestamp, "LIVE" if live else "DRY-RUN", "TF2-Test01", exc
            )
        )
        return

    for policy in INSTANCES:
        name = policy["name"]
        try:
            instance = find_named_instance(instances, name)
            app_state, running = get_application_state(instance)
        except RuntimeError as exc:
            print(
                "{} mode={} instance={} ERROR={} AppState=UNKNOWN AMP_RUNNING=UNKNOWN "
                "stopped_debounce={} desired=RETAINED observed=NOT_CHECKED "
                "operation=NO_ACTION_INSTANCE_OR_API_ERROR".format(
                    timestamp, "LIVE" if live else "DRY-RUN", name, exc,
                    stopped_counts[name]
                )
            )
            continue

        if app_state not in (0, 10, 20, 30, 40, 45, 50):
            desired = None
            policy_reason = "UNKNOWN_STATE_NO_STOP_INFERENCE"
        else:
            desired, policy_reason, _ = set_mapping_desired(
                policy, app_state, running, stopped_counts
            )

        if desired is True:
            desired_text = "MAPPED"
        elif desired is False:
            desired_text = "UNMAPPED"
        else:
            desired_text = "RETAINED"

        for port in policy["ports"]:
            observed, operation = operation_for_port(
                port, desired, mappings, policy_reason, live
            )
            if live:
                if operation == "WOULD_ADD_UDP_PORT_MAP":
                    operation = execute_add(port, command_runner)
                elif operation == "WOULD_REFRESH":
                    operation = execute_refresh(port, command_runner)
                elif operation == "WOULD_REMOVE_OWNED_MAPPING":
                    operation = execute_delete(port, command_runner)
            mapping_text = "{} {} -> {}:{} description={}".format(
                port["protocol"],
                port["external_port"],
                port["internal_address"],
                port["internal_port"],
                port["description"],
            )
            print(
                "{} instance={} AppState={} AMP_RUNNING={} stopped_debounce={} "
                "desired={} policy={} observed={} operation=[{}] {} {}"
                .format(
                    timestamp,
                    name,
                    app_state,
                    str(running).upper() if isinstance(running, bool) else str(running),
                    stopped_counts[name],
                    desired_text,
                    policy_reason,
                    observed,
                    "LIVE" if live else "DRY-RUN",
                    operation,
                    mapping_text,
                )
            )


def main():
    parser = argparse.ArgumentParser(
        description="AMP application-state to UPnP mapping synchroniser"
    )
    parser.add_argument("--once", action="store_true", help="poll one time and exit")
    parser.add_argument(
        "--live",
        action="store_true",
        help="explicitly permit add, refresh and delete operations",
    )
    parser.add_argument(
        "--env-file",
        default=os.environ.get("AMP_PORT_SYNC_ENV_FILE", DEFAULT_ENV_FILE),
        help="credential environment file (default: {})".format(DEFAULT_ENV_FILE),
    )
    args = parser.parse_args()
    mode = "LIVE" if args.live else "DRY-RUN"
    print(
        "{} mode={} instance=TF2-Test01 UDP27015".format(
            iso_timestamp(), mode
        )
    )

    for policy in INSTANCES:
        policy["desired_state"] = None

    stopped_counts = {policy["name"]: 0 for policy in INSTANCES}

    try:
        credentials = read_env_file(args.env_file)
        global ADS_URL
        ADS_URL = validate_ads_url(
            credentials.get("AMP_ADS_URL", DEFAULT_ADS_URL)
        )
        session_id = login(
            credentials["AMP_PORT_SYNC_USERNAME"],
            credentials["AMP_PORT_SYNC_PASSWORD"],
        )
    except RuntimeError as exc:
        print("{} ERROR={}".format(iso_timestamp(), exc), file=sys.stderr)
        return 2

    if args.once:
        poll_once(session_id, stopped_counts, live=args.live)
        return 0

    while True:
        poll_once(session_id, stopped_counts, live=args.live)
        time.sleep(POLL_SECONDS)


def main_entry():
   try:
       return main()
   except KeyboardInterrupt:
       print(
           "{} AMP port synchroniser stopped by Ctrl+C.".format(iso_timestamp()),
           file=sys.stderr,
       )
       return 0


if __name__ == "__main__":
   raise SystemExit(main_entry())
