import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path


SOURCE = Path(__file__).parents[1] / "src" / "amp_port_sync.py"
SPEC = importlib.util.spec_from_file_location("amp_port_sync", SOURCE)
amp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(amp)


PORT = {
    "protocol": "UDP",
    "external_port": 27015,
    "internal_address": "192.168.178.19",
    "internal_port": 27015,
    "description": "AMP-LIVE:TF2-Test01:game",
}


def exact_mapping(lease=900):
    return [{
        "protocol": "UDP",
        "external_port": 27015,
        "internal_address": "192.168.178.19",
        "internal_port": 27015,
        "description": "AMP-LIVE:TF2-Test01:game",
        "lease_seconds": lease,
    }]


class InstanceDiscoveryTests(unittest.TestCase):
    def test_nested_one_target_and_exact_instance(self):
        response = [{
            "FriendlyName": "Local Instances",
            "AvailableInstances": [
                {"InstanceName": "ADS01", "AppState": 20, "Running": True},
                {"InstanceName": "TF2-Test01", "AppState": 20, "Running": True},
            ],
        }]
        instances = amp.parse_instance_response(response)
        instance = amp.find_named_instance(instances, "TF2-Test01")
        self.assertEqual(instance["AppState"], 20)

    def test_multiple_target_groups(self):
        response = [
            {"AvailableInstances": [
                {"InstanceName": "ADS01", "AppState": 20, "Running": True},
            ]},
            {"AvailableInstances": [
                {"InstanceName": "TF2-Test01", "AppState": 10, "Running": True},
            ]},
        ]
        instances = amp.parse_instance_response(response)
        instance = amp.find_named_instance(instances, "TF2-Test01")
        self.assertEqual(instance["AppState"], 10)

    def test_missing_available_instances_is_malformed(self):
        with self.assertRaises(RuntimeError):
            amp.parse_instance_response([{"FriendlyName": "Local Instances"}])

    def test_malformed_available_instances_is_rejected(self):
        for response in (
            [{"AvailableInstances": "bad"}],
            [{"AvailableInstances": ["bad"]}],
        ):
            with self.assertRaises(RuntimeError):
                amp.parse_instance_response(response)

    def test_target_group_without_tf2_is_not_matched(self):
        response = [{"AvailableInstances": [
            {"InstanceName": "TF2-Test02", "AppState": 0, "Running": True},
        ]}]
        instances = amp.parse_instance_response(response)
        with self.assertRaises(RuntimeError):
            amp.find_named_instance(instances, "TF2-Test01")

    def test_only_exact_instance_name_matches(self):
        response = [{"AvailableInstances": [
            {"InstanceName": "TF2-Test010", "AppState": 0, "Running": True},
            {"InstanceName": "Not-TF2-Test01", "AppState": 0, "Running": True},
        ]}]
        instances = amp.parse_instance_response(response)
        with self.assertRaises(RuntimeError):
            amp.find_named_instance(instances, "TF2-Test01")


class StateAndDebounceTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"name": "TF2-Test01", "desired_state": None}
        self.counts = {"TF2-Test01": 0}

    def test_mapped_states(self):
        for state in (10, 20, 30, 45, 50):
            desired, reason, _ = amp.set_mapping_desired(
                self.policy, state, True, self.counts
            )
            self.assertTrue(desired)
            self.assertEqual(reason, "APP_STATES")

    def test_stopping_and_unknown_states(self):
        policy = {"name": "TF2-Test01", "desired_state": None}
        counts = {"TF2-Test01": 0}
        desired, reason, _ = amp.set_mapping_desired(policy, 40, True, counts)
        self.assertIsNone(desired)
        self.assertEqual(reason, "STOPPING_RETAIN_UNKNOWN")
        desired, reason, _ = amp.set_mapping_desired(policy, 99, True, counts)
        self.assertIsNone(desired)
        self.assertEqual(reason, "UNKNOWN_STATE_NO_STOP_INFERENCE")

    def test_stopped_loop_reaches_three(self):
        results = [
            amp.set_mapping_desired(self.policy, 0, True, self.counts)
            for _ in range(3)
        ]
        self.assertEqual(results[0][1], "STOPPED_DEBOUNCE_1")
        self.assertEqual(results[1][1], "STOPPED_DEBOUNCE_2")
        self.assertEqual(results[2][1], "STOPPED_DEBOUNCED_3")
        self.assertFalse(results[2][0])

    def test_each_once_process_observation_is_one(self):
        for _ in range(3):
            policy = {"name": "TF2-Test01", "desired_state": None}
            counts = {"TF2-Test01": 0}
            _, reason, count = amp.set_mapping_desired(policy, 0, True, counts)
            self.assertEqual(reason, "STOPPED_DEBOUNCE_1")
            self.assertEqual(count, 1)


class MutatorSafetyTests(unittest.TestCase):
    def test_mutators_are_argument_arrays_not_shells(self):
        self.assertEqual(
            amp.ADD_ARGS,
            [
                "upnpc",
                "-e",
                "AMP-LIVE:TF2-Test01:game",
                "-a",
                "192.168.178.19",
                "27015",
                "27015",
                "UDP",
                "900",
            ],
        )
        self.assertEqual(amp.DELETE_ARGS, ["upnpc", "-d", "27015", "UDP"])
        with open(SOURCE, "r", encoding="utf-8") as source:
            text = source.read()
        self.assertNotIn("shell=True", text)

    def test_dry_run_defaults_to_no_mutation(self):
        _, operation = amp.operation_for_port(
            PORT, True, [], "APP_STATES", False
        )
        self.assertEqual(operation, "WOULD_ADD_UDP_PORT_MAP")
        calls = []
        amp.poll_once = amp.poll_once
        self.assertFalse(calls)

    def test_add_refresh_delete_exact_classification(self):
        _, add = amp.operation_for_port(PORT, True, [], "APP_STATES", True)
        self.assertEqual(add, "WOULD_ADD_UDP_PORT_MAP")
        _, active = amp.operation_for_port(
            PORT, True, exact_mapping(900), "APP_STATES", True
        )
        self.assertEqual(active, "REFRESH_NOT_YET_DUE")
        _, due = amp.operation_for_port(
            PORT, True, exact_mapping(500), "APP_STATES", True
        )
        self.assertEqual(due, "WOULD_REFRESH")

    def test_foreign_and_mismatched_maps_are_conflicts(self):
        foreign = [{
            "protocol": "UDP",
            "external_port": 27015,
            "internal_address": "192.168.178.72",
            "internal_port": 27015,
            "description": "qBittorrent",
        }]
        mismatch = [{
            "protocol": "UDP",
            "external_port": 27015,
            "internal_address": "192.168.178.19",
            "internal_port": 27016,
            "description": "AMP-LIVE:TF2-Test01:game",
        }]
        self.assertIn(
            "CONFLICT",
            amp.operation_for_port(PORT, True, foreign, "APP_STATES", True)[1],
        )
        self.assertIn(
            "CONFLICT",
            amp.operation_for_port(PORT, True, mismatch, "APP_STATES", True)[1],
        )

    def test_stopped_and_unknown_labels(self):
        _, stopped = amp.operation_for_port(
            PORT, None, exact_mapping(), "STOPPED_DEBOUNCE_1", True
        )
        self.assertEqual(stopped, "NO_ACTION_STOPPED_DEBOUNCE")
        _, unknown = amp.operation_for_port(
            PORT, None, [], "UNKNOWN_STATE_NO_STOP_INFERENCE", True
        )
        self.assertEqual(unknown, "NO_ACTION_UNKNOWN_OR_ERROR")

    def test_add_success_failure_and_unverified(self):
        old = amp.inspect_upnp
        responses = iter([[], exact_mapping()])
        amp.inspect_upnp = lambda: next(responses)
        calls = []
        self.assertEqual(
            amp.execute_add(PORT, lambda args: calls.append(args) or 0),
            "ADD_SUCCEEDED_VERIFIED",
        )
        self.assertEqual(calls, [amp.ADD_ARGS])

        amp.inspect_upnp = lambda: []
        self.assertEqual(
            amp.execute_add(PORT, lambda args: 7),
            "ADD_FAILED",
        )
        responses = iter([[], []])
        amp.inspect_upnp = lambda: next(responses)
        self.assertEqual(
            amp.execute_add(PORT, lambda args: 0),
            "ADD_UNVERIFIED",
        )
        amp.inspect_upnp = old

    def test_refresh_success_failure_and_unverified(self):
        old = amp.inspect_upnp
        responses = iter([exact_mapping(500), exact_mapping(900)])
        amp.inspect_upnp = lambda: next(responses)
        self.assertEqual(
            amp.execute_refresh(PORT, lambda args: 0),
            "REFRESH_SUCCEEDED_VERIFIED",
        )
        amp.inspect_upnp = lambda: exact_mapping(500)
        self.assertEqual(
            amp.execute_refresh(PORT, lambda args: 8),
            "REFRESH_FAILED",
        )
        responses = iter([exact_mapping(500), []])
        amp.inspect_upnp = lambda: next(responses)
        self.assertEqual(
            amp.execute_refresh(PORT, lambda args: 0),
            "REFRESH_UNVERIFIED",
        )
        amp.inspect_upnp = old

    def test_delete_success_failure_and_unverified(self):
        old = amp.inspect_upnp
        responses = iter([exact_mapping(), []])
        amp.inspect_upnp = lambda: next(responses)
        self.assertEqual(
            amp.execute_delete(PORT, lambda args: 0),
            "DELETE_SUCCEEDED_VERIFIED",
        )
        amp.inspect_upnp = lambda: exact_mapping()
        self.assertEqual(
            amp.execute_delete(PORT, lambda args: 9),
            "DELETE_FAILED",
        )
        responses = iter([exact_mapping(), exact_mapping()])
        amp.inspect_upnp = lambda: next(responses)
        self.assertEqual(
            amp.execute_delete(PORT, lambda args: 0),
            "DELETE_UNVERIFIED",
        )
        amp.inspect_upnp = old

    def test_foreign_delete_invokes_no_mutator(self):
        old = amp.inspect_upnp
        foreign = [{
            "protocol": "UDP",
            "external_port": 27015,
            "internal_address": "192.168.178.72",
            "internal_port": 27015,
            "description": "qBittorrent",
        }]
        amp.inspect_upnp = lambda: foreign
        calls = []
        self.assertEqual(
            amp.execute_delete(PORT, lambda args: calls.append(args) or 0),
            "NO_ACTION_NOT_EXACTLY_OWNED",
        )
        self.assertEqual(calls, [])
        amp.inspect_upnp = old

    def test_api_and_upnp_failures_never_mutate(self):
        old_get = amp.get_instances
        old_inspect = amp.inspect_upnp
        mutations = []

        amp.get_instances = lambda sid: (_ for _ in ()).throw(
            RuntimeError("synthetic API failure")
        )
        with contextlib.redirect_stdout(io.StringIO()):
            amp.poll_once(
                "redacted",
                {"TF2-Test01": 0},
                True,
                lambda args: mutations.append(args) or 0,
            )
        self.assertEqual(mutations, [])

        amp.get_instances = old_get
        amp.inspect_upnp = lambda: (_ for _ in ()).throw(
            RuntimeError("synthetic UPnP failure")
        )
        with contextlib.redirect_stdout(io.StringIO()):
            amp.poll_once(
                "redacted",
                {"TF2-Test01": 0},
                True,
                lambda args: mutations.append(args) or 0,
            )
        self.assertEqual(mutations, [])
        amp.inspect_upnp = old_inspect


class ParserAndShutdownTests(unittest.TestCase):
    def test_special_password_characters_are_preserved(self):
        special = '  "Pa ss\\word=$=%!" é'
        with tempfile.TemporaryDirectory() as directory:
            env = Path(directory) / "amp.env"
            env.write_text(
                "AMP_PORT_SYNC_USERNAME=chosen-user\n"
                "AMP_PORT_SYNC_PASSWORD=" + special + "\n",
                encoding="utf-8",
            )
            env.chmod(0o600)
            values = amp.read_env_file(env)
            self.assertEqual(values["AMP_PORT_SYNC_PASSWORD"], special)

    def test_upnpc_output_requires_recognisable_table(self):
        text = (
            " i protocol exPort->inAddr:inPort description remoteHost leaseTime\n"
            " 0 UDP 27015->192.168.178.19:27015 "
            "'AMP-LIVE:TF2-Test01:game' '' 900\n"
        )
        self.assertEqual(len(amp.parse_upnpc_list(text)), 1)
        with self.assertRaises(RuntimeError):
            amp.parse_upnpc_list("unexpected malformed output")

    def test_clean_keyboard_interrupt(self):
        old_main = amp.main
        amp.main = lambda: (_ for _ in ()).throw(KeyboardInterrupt())
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            status = amp.main_entry()
        amp.main = old_main
        self.assertEqual(status, 0)
        self.assertIn("stopped by Ctrl+C", stderr.getvalue())
        self.assertNotIn("Traceback", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
