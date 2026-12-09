# ROS 2 — recording action goals and their results

<!-- SPDX-FileCopyrightText: Assault Consulting -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

A ROS 2 action has the shape of a tool call: a goal goes out, a result
comes back with a status. `pala_action_reporter.py` is one file that wraps
rclpy's action client: the code that commands the robot calls `send` in
place of `send_goal`, and each goal and its result land on a Palimpsests
chain as a `TOOL_CALL` / `TOOL_RESULT` pair marked `reported-by-client`,
through `POST /v1/pala/events`. Standard library and rclpy only; the
package itself is not installed on the robot's side.

| ROS 2 | On the chain |
|---|---|
| action name (`/turtle1/rotate_absolute`) | the tool's name |
| goal message, as a JSON object | digest of the arguments |
| result message, as a JSON object | digest of the result |
| `STATUS_SUCCEEDED` / `ABORTED` / `CANCELED` | outcome `ok` / `error` / `cancelled` |
| goal rejected by the server | outcome `error`, content `{"rejected": true}` |
| any other status | no outcome: the log says `unobserved` |

## Setup

1. On the machine that keeps the log: `pip install 'palimpsests[serve]'`,
   set `PALIMPSESTS_SERVE_API_KEY`, run `palimpsests serve`. Use 0.16.1 or
   newer: a result is a JSON object, and 0.16.0 digested those in a form
   `pala payload-check` cannot reproduce.
2. Where the commanding node runs: put `pala_action_reporter.py` beside
   it, set `PALIMPSESTS_SERVE_API_KEY` to the same value and, if the serve
   is on another host, `PALA_EVENTS_URL`.
3. In the node:

   ```python
   from pala_action_reporter import ReportingActionClient

   client = ReportingActionClient(node, RotateAbsolute, "/turtle1/rotate_absolute")
   client.send(RotateAbsolute.Goal(theta=1.5))
   ```

`example_turtlesim.py` sends two goals to turtlesim, one that completes
and one that is cancelled.

## What this is not

- **Not a recorder of topics.** Sensor data, `cmd_vel`, feedback messages
  and everything a bag records stay in the bag. This records decisions:
  which goal was sent, and how it ended.
- **Not in the control loop, and not a safety function.** Each report is
  a blocking HTTP request with a five-second timeout, made before the
  goal is sent. A goal is not sent if the report fails: the exception
  reaches the caller. Decide whether that is what your robot should do.
- **Only what this client sends.** A goal sent by another node, by
  `ros2 action send_goal` or by a plain `ActionClient` leaves no record.
- **The commander's word, not the robot's.** The record says what the
  commanding code reported. The action server does not sign anything.
- **Floating-point fields are recorded as rclpy gives them.** A `float32`
  result of `-1.488` is the JSON number `-1.4880000352859497`; a value
  shown for checking must be written the same way.
- **A goal with no reported result has none in the log.** With
  palimpsests 0.16 the serve closed such a goal as `cancelled` when it
  stopped, whatever the robot went on to do; stop the commander before
  the serve. From 0.17 the serve writes nothing for it: the goal stays
  open, and `pala verify` notes it (`tool_call_unanswered`).

## Checked

palimpsests 0.16.1 from PyPI; ROS 2 Lyrical Luth from the RoboStack conda
channel (Python 3.14, `rmw_fastrtps_cpp`), Ubuntu 24.04, 8 December 2026;
turtlesim run headless. Not run on a robot, with Nav2 or MoveIt 2, or on
another middleware.
