# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: Apache-2.0
"""Three navigation goals through the reporting client: one reached, one
cancelled on the way, one outside the map."""
import rclpy
import time
from geometry_msgs.msg import PoseStamped, PoseWithCovarianceStamped
from nav2_msgs.action import NavigateToPose
from pala_action_reporter import ReportingActionClient

rclpy.init()
node = rclpy.create_node("nav_commander")

# The loopback simulator starts once it is told where the robot is.
start = PoseWithCovarianceStamped()
start.header.frame_id = "map"
start.pose.pose.position.x = -2.0
start.pose.pose.position.y = -0.5
start.pose.pose.orientation.w = 1.0
pub = node.create_publisher(PoseWithCovarianceStamped, "initialpose", 10)
for _ in range(20):
    start.header.stamp = node.get_clock().now().to_msg()
    pub.publish(start)
    rclpy.spin_once(node, timeout_sec=0.5)
time.sleep(5)


def goal(x: float, y: float) -> NavigateToPose.Goal:
    pose = PoseStamped()
    pose.header.frame_id = "map"
    pose.pose.position.x = x
    pose.pose.position.y = y
    pose.pose.orientation.w = 1.0
    return NavigateToPose.Goal(pose=pose)


client = ReportingActionClient(node, NavigateToPose, "/navigate_to_pose")
for x, y, cancel in ((-1.0, -0.5, None), (1.5, 0.5, 2.0), (100.0, 100.0, None)):
    wrapped = client.send(goal(x, y), cancel_after=cancel)
    status = wrapped.status if wrapped else "rejected"
    print("commander: goal", (x, y), "status", status, flush=True)
node.destroy_node()
rclpy.shutdown()
