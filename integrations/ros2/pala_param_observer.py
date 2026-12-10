# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Record the parameters of ROS 2 nodes and every change to them.

For each node it is given, this node reads the parameters as they are
when it starts and reports them to a palimpsests serve. From then on it
reports every message about that node on ``/parameter_events``: what was
declared, what was changed and to which value, what was removed.

The log holds a fingerprint of each report, not the values. With
``--keep DIR`` what was reported is written to ``DIR/<seq>.json``, the
file to give ``palimpsests pala payload-check`` later.

Standard library and rclpy only.

    python pala_param_observer.py [--keep DIR] /node_name [/another_node ...]
"""
from __future__ import annotations

import json
import os
import rclpy
import sys
import urllib.request
import uuid
from pathlib import Path
from rcl_interfaces.msg import ParameterEvent
from rclpy.executors import ExternalShutdownException
from rclpy.node import Node
from rclpy.parameter import parameter_value_to_python
from rclpy.parameter_client import AsyncParameterClient
from rclpy.qos import qos_profile_parameter_events


def report(events: list[dict]) -> dict:
    url = os.environ.get("PALA_EVENTS_URL", "http://127.0.0.1:11435/v1/pala/events")
    request = urllib.request.Request(
        url,
        data=json.dumps({"events": events}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + os.environ["PALIMPSESTS_SERVE_API_KEY"],
        },
    )
    with urllib.request.urlopen(request, timeout=5) as reply:
        return json.load(reply)


def plain(value):
    """A parameter value as JSON has it: arrays as lists, bytes as numbers."""
    if isinstance(value, (bytes, bytearray)):
        return list(value)
    if isinstance(value, (list, tuple)) or hasattr(value, "tolist"):
        return [plain(v) for v in value]
    return value


def values(parameters) -> dict:
    return {p.name: plain(parameter_value_to_python(p.value)) for p in parameters}


class ParamObserver(Node):
    def __init__(self, nodes: list[str], keep: Path | None):
        super().__init__("pala_param_observer")
        self.nodes = set(nodes)
        self.keep = keep
        self.waiting: list[tuple[str, dict]] = []  # seen and not yet on the record
        self.create_subscription(ParameterEvent, "/parameter_events", self.on_event,
                                 qos_profile_parameter_events)
        self.create_timer(1.0, self.flush)
        for name in nodes:
            self.snapshot(name)

    def snapshot(self, name: str) -> None:
        """The parameters as they are now: what later changes are changes from."""
        client = AsyncParameterClient(self, name)
        if not client.wait_for_services(timeout_sec=5.0):
            self.get_logger().error(f"{name}: no parameter services; its start state is unrecorded")
            return
        listed = client.list_parameters()
        rclpy.spin_until_future_complete(self, listed, timeout_sec=5.0)
        if listed.result() is None:
            self.get_logger().error(f"{name}: parameters not listed; start state unrecorded")
            return
        names = sorted(listed.result().result.names)
        got = client.get_parameters(names)
        rclpy.spin_until_future_complete(self, got, timeout_sec=5.0)
        if got.result() is None or len(got.result().values) != len(names):
            self.get_logger().error(f"{name}: parameters not read; start state unrecorded")
            return
        state = {n: plain(parameter_value_to_python(v))
                 for n, v in zip(names, got.result().values, strict=True)}
        self.waiting.append((f"{name}/parameters", {"parameters": state}))
        self.flush()

    def on_event(self, msg: ParameterEvent) -> None:
        if msg.node not in self.nodes:
            return
        self.waiting.append((f"{msg.node}/parameter_event", {
            # the node's own clock: when it says the change was made
            "at": f"{msg.stamp.sec}.{msg.stamp.nanosec:09d}",
            "new": values(msg.new_parameters),
            "changed": values(msg.changed_parameters),
            "deleted": sorted(p.name for p in msg.deleted_parameters),
        }))
        self.flush()

    def flush(self) -> None:
        # In the order seen. A change is not repeated by ROS, so one that
        # could not be reported is kept here and tried again, before any
        # later one.
        while self.waiting:
            name, arguments = self.waiting[0]
            call_id = uuid.uuid4().hex
            try:
                reply = report([
                    {"type": "tool_call", "id": call_id, "name": name, "arguments": arguments},
                    {"type": "tool_result", "call_id": call_id, "outcome": "ok"},
                ])
            except OSError as error:
                self.get_logger().error(
                    f"report failed, {len(self.waiting)} waiting, will retry: {error}")
                return
            self.waiting.pop(0)
            seq = reply["results"][0]["seq"]
            if self.keep is not None:
                self.keep.mkdir(parents=True, exist_ok=True)
                (self.keep / f"{seq}.json").write_text(
                    json.dumps(arguments, indent=1) + "\n", encoding="utf-8")
            self.get_logger().info(f"{name}: seq {seq}")


def main() -> None:
    args = sys.argv[1:]
    keep = None
    if args[:1] == ["--keep"] and len(args) >= 2:
        keep, args = Path(args[1]), args[2:]
    if not args or any(not a.startswith("/") for a in args):
        sys.exit("usage: pala_param_observer.py [--keep DIR] /node_name [...]")
    rclpy.init()
    node = ParamObserver(args, keep)
    try:
        rclpy.spin(node)
    except (KeyboardInterrupt, ExternalShutdownException):
        pass
    finally:
        if node.waiting:
            node.get_logger().error(f"stopped with {len(node.waiting)} reports not made")
        node.destroy_node()


if __name__ == "__main__":
    main()
