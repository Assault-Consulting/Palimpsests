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

## Two ways, and what each sees

| | `pala_action_reporter.py` | `pala_action_observer.py` |
|---|---|---|
| Where it runs | inside the node that sends goals, in place of its action client | a node of its own; nothing else changes |
| Which goals it records | the ones sent through it | every goal the action server accepts, whoever sent it |
| What a record commits to | the goal message and the result message | the goal's id, and nothing of its content |
| When the record is made | before the goal is sent | when the server's status message arrives |
| A goal the server rejects | recorded, as an error | not tried; a rejected goal is not expected on the status topic |

They answer different questions. The reporter is the commander's own
account: what it sent and what came back. The observer is an account
from beside the server: which goals it took and how they ended, also
from clients that report nothing. Run together, a chain holds two pairs
for one goal, one from each party, and nothing but their order says they
are about the same goal.

## Parameters and their changes

`pala_param_observer.py` is a node of its own. For each node it is given
it reads the parameters as they are when it starts and reports them as
`<node>/parameters`; from then on it reports every message about that
node on `/parameter_events` as `<node>/parameter_event`, with what was
declared, changed and removed and the node's own time of the change.
Each is one `TOOL_CALL` / `TOOL_RESULT` pair; the chain commits to the
values and holds none of them. With `--keep DIR` the reported values are
written to `DIR/<seq>.json` for `palimpsests pala payload-check`.

A change that cannot be reported is kept and tried again every second,
before any later one. It does not know who made a change: ROS 2 does not
say. Steps and the run:
<https://palimpsests.dev/runbook/ros2-parameter-changes/>.

## A bag on the same record

`pala_bag_digest.py` lists a closed bag's files with their sizes and
SHA-256 digests and reports the list as one `TOOL_CALL` / `TOOL_RESULT`
pair named `rosbag2/bag`. The chain commits to the list; the list is
kept beside the bag as `<bag>.files.json`. `check` compares the bag with
that list, and `list` prints the list as the bag is now, for
`palimpsests pala payload-check`. Standard library only: it does not
need ROS 2 and can run where the bag was copied to.

It covers whole files from the moment of `seal`, not messages and not
the time before. Steps and the run:
<https://palimpsests.dev/runbook/rosbag-integrity/>.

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
and one that is cancelled. `example_nav2.py` sends three navigation goals
to Nav2.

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

## The observer

```bash
export PALIMPSESTS_SERVE_API_KEY=...
python pala_action_observer.py /turtle1/rotate_absolute /another/action
```

Every action server publishes its goals' status on a hidden topic,
`<action>/_action/status`. The observer subscribes to it for each action
named, reports a goal when it first sees it and the end when the status
becomes final. The arguments it reports are `{"goal_id": "<32 hex>"}`, so
a record can later be shown to be about one goal id with
`pala payload-check`.

What it does not do:

- **It does not see what the goal asked for, or what came back.** The
  status topic carries an id and a status.
- **Its record carries the time the status was seen**, not the time the
  server accepted the goal. Started after a goal ended, it records that
  goal when it starts, from the status the server still publishes.
- **It misses a goal the server has already forgotten**, and one that
  starts and ends while the observer is not running.
- **It keeps what it has reported in memory.** Restarted, it reports
  again the goals the server still lists; the serve then holds two pairs
  for them.
- **If the serve cannot be reached it logs the error and tries again**
  at the next status message. It does not stop the robot, and a goal
  whose last status it could not report stays unreported.

## Checked

palimpsests 0.16.1 from PyPI; ROS 2 Lyrical Luth from the RoboStack conda
channel (Python 3.14, `rmw_fastrtps_cpp`), Ubuntu 24.04; turtlesim run
headless.

- The reporter, 8 December 2026: a goal that completed, one cancelled, a
  commander killed in the middle.
- The observer, 9 December 2026: three goals from an ordinary action
  client that reports nothing — completed, cancelled, completed — each
  recorded with its outcome; a goal id checked against its record; the
  observer started after three goals had ended, which it then recorded,
  and a fourth sent afterwards.

- Both together on Nav2, 9 December 2026: Nav2 1.5.2 with the TurtleBot 3
  loopback simulation; `example_nav2.py` sent three navigation goals
  through the reporter — reached, cancelled, outside the map — while the
  observer watched `/navigate_to_pose`, `/compute_path_to_pose`,
  `/follow_path` and three recovery actions. One chain of 26 records
  holds the commander's account, the observer's, and the planning and
  path-following steps the navigator ran for each goal.

Not run on a robot, with MoveIt 2, with sensors or obstacles, or on
another middleware.
