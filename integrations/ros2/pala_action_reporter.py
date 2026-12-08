# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Report a ROS 2 action goal and its result to a palimpsests serve.

The code that commands the robot calls ``send`` in place of the action
client's own ``send_goal``: the goal is reported before it is sent, the
result after it arrives, under one id. Standard library and rclpy only.
"""
from __future__ import annotations

import json
import os
import rclpy
import urllib.request
import uuid
from action_msgs.msg import GoalStatus
from rclpy.action import ActionClient
from rosidl_runtime_py import message_to_ordereddict

OUTCOME = {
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


class ReportingActionClient:
    def __init__(self, node, action_type, action_name: str):
        self.node = node
        self.name = action_name
        self.client = ActionClient(node, action_type, action_name)

    def send(self, goal, cancel_after: float | None = None):
        call_id = uuid.uuid4().hex
        arguments = message_to_ordereddict(goal)
        # Before the robot moves: a goal that never gets a result is then
        # a call with no result in the log, which is what happened.
        reply = report([{"type": "tool_call", "id": call_id,
                         "name": self.name, "arguments": arguments}])
        print("reported goal  ", json.dumps(arguments), "->", reply["results"][0])

        self.client.wait_for_server()
        future = self.client.send_goal_async(goal)
        rclpy.spin_until_future_complete(self.node, future)
        handle = future.result()
        if not handle.accepted:
            report([{"type": "tool_result", "call_id": call_id, "outcome": "error",
                     "content": {"rejected": True}}])
            return None

        result_future = handle.get_result_async()
        if cancel_after is not None:
            rclpy.spin_until_future_complete(self.node, result_future,
                                             timeout_sec=cancel_after)
            if not result_future.done():
                rclpy.spin_until_future_complete(self.node, handle.cancel_goal_async())
        rclpy.spin_until_future_complete(self.node, result_future)
        wrapped = result_future.result()

        content = message_to_ordereddict(wrapped.result)
        event = {"type": "tool_result", "call_id": call_id, "content": content}
        outcome = OUTCOME.get(wrapped.status)
        if outcome is not None:  # an unknown status is left unobserved
            event["outcome"] = outcome
        reply = report([event])
        print("reported result", json.dumps(content), "status", wrapped.status,
              "->", reply["results"][0])
        return wrapped
