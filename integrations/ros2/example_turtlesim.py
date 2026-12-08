# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Two goals to turtlesim's rotate_absolute: one completes, one is cancelled."""
import rclpy
from pala_action_reporter import ReportingActionClient
from turtlesim_msgs.action import RotateAbsolute

rclpy.init()
node = rclpy.create_node("pala_turtle_commander")
client = ReportingActionClient(node, RotateAbsolute, "/turtle1/rotate_absolute")

client.send(RotateAbsolute.Goal(theta=1.5))
client.send(RotateAbsolute.Goal(theta=-1.5), cancel_after=0.5)

node.destroy_node()
rclpy.shutdown()
