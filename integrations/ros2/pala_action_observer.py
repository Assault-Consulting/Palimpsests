# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Record ROS 2 action goals from outside the nodes that send and serve them.

Every action server publishes the status of its goals on a hidden topic,
``<action>/_action/status``. This node subscribes to that topic for each
action it is given and reports to a palimpsests serve: a goal when it is
first seen, and how it ended when its status becomes final.

It sees less than the commanding code does. The status topic carries a
goal's id and its status, and nothing of the goal's content or the
result's. So a record made here says "a goal with this id was accepted by
this action server, and ended so", and commits to the id alone.

Standard library and rclpy only.

    python pala_action_observer.py /turtle1/rotate_absolute [/another/action ...]
"""
from __future__ import annotations

import json
import os
import rclpy
import sys
import urllib.request
from action_msgs.msg import GoalStatus, GoalStatusArray
from rclpy.executors import ExternalShutdownException
from rclpy.node import Node
from rclpy.qos import DurabilityPolicy, QoSProfile, ReliabilityPolicy

FINAL = {
    GoalStatus.STATUS_SUCCEEDED: "ok",
    GoalStatus.STATUS_ABORTED: "error",
    GoalStatus.STATUS_CANCELED: "cancelled",
}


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


class ActionObserver(Node):
    def __init__(self, actions: list[str]):
        super().__init__("pala_action_observer")
        # The status topic is latched: a late subscriber gets the last
        # message, which lists goals the server still remembers.
        qos = QoSProfile(depth=10, reliability=ReliabilityPolicy.RELIABLE,
                         durability=DurabilityPolicy.TRANSIENT_LOCAL)
        self.open: set[str] = set()   # goals reported and not yet ended
        self.done: set[str] = set()   # goals whose end was reported
        for action in actions:
            self.create_subscription(
                GoalStatusArray, f"{action}/_action/status",
                lambda msg, action=action: self.on_status(action, msg), qos,
            )

    def on_status(self, action: str, msg: GoalStatusArray) -> None:
        for status in msg.status_list:
            goal_id = bytes(status.goal_info.goal_id.uuid).hex()
            key = f"{action} {goal_id}"
            if key in self.done:
                continue
            events = []
            if key not in self.open:
                # The id is what this record commits to: it is all of the
                # goal that the status topic shows.
                events.append({"type": "tool_call", "id": key, "name": action,
                               "arguments": {"goal_id": goal_id}})
            outcome = FINAL.get(status.status)
            if outcome is not None:
                events.append({"type": "tool_result", "call_id": key, "outcome": outcome})
            if not events:
                continue
            try:
                reply = report(events)
            except OSError as error:
                # An observer must not take the robot down with it. The
                # goal is left unreported and tried again at the next
                # status message.
                self.get_logger().error(f"report failed, will retry: {error}")
                return
            self.open.add(key)
            if outcome is not None:
                self.open.discard(key)
                self.done.add(key)
            self.get_logger().info(
                f"{action} goal {goal_id[:8]} status {status.status}: "
                f"{[r.get('seq', '-') for r in reply['results']]}"
            )


def main() -> None:
    actions = sys.argv[1:]
    if not actions:
        sys.exit("usage: pala_action_observer.py /action/name [...]")
    rclpy.init()
    node = ActionObserver(actions)
    try:
        rclpy.spin(node)
    except (KeyboardInterrupt, ExternalShutdownException):
        pass  # stopped from outside: nothing is left half-reported
    finally:
        node.destroy_node()


if __name__ == "__main__":
    main()
