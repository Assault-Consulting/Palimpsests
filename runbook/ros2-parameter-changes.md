---
title: Record every change to a ROS 2 node's parameters
slug: ros2-parameter-changes
group: record
order: 11
updated: 2026-12-10
description: A parameter changed at run time changes what a robot does, and ROS 2 keeps no history of it. Record a node's parameters at start and every change after, in a log that shows any later edit.
next: ros2-action-audit-trail, rosbag-integrity, detect-log-tampering
seo_title: ROS 2 parameter changes: a tamper-evident record
seo_description: Record a ROS 2 node's parameters at start and every later change in a tamper-evident log, with a watcher on /parameter_events. No change to the node.
---

A speed limit, a safety distance, a controller gain: on a ROS 2 robot these are parameters, and a parameter can be changed while the robot runs. One command does it. The node says so once, on the topic `/parameter_events`, and then the old value is gone. Afterwards nothing on the robot shows that the limit was different an hour ago.

This page records a node's parameters as they are at the start, and every change after that, in a log that shows any later edit. Nothing in the node is changed.

## You need

- ROS 2 with rclpy. This page was run on Lyrical Luth with turtlesim.
- Python 3.11 or newer for the server that keeps the log. It can be another machine.
- The file [`pala_param_observer.py`](https://github.com/Assault-Consulting/Palimpsests/blob/main/integrations/ros2/pala_param_observer.py).

## Steps

### 1. Start the server that keeps the log

```bash
pip install 'palimpsests[serve]'
export PALIMPSESTS_ALLOW_UNENCRYPTED_AUDIT=1
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
palimpsests serve
```

The log is the file `~/.config/palimpsests/serve.pala`. It can be the same server and the same log that record [the robot's goals](https://palimpsests.dev/runbook/ros2-action-audit-trail/).

### 2. Start the watcher for the nodes you care about

In the shell where ROS 2 is set up, with the node already running:

```bash
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
python3 pala_param_observer.py --keep kept /turtlesim
```

```text
[pala_param_observer]: /turtlesim/parameters: seq 3
```

It read the node's parameters and reported them. With `--keep kept`, what it reported is in `kept/3.json`:

```json
{
 "parameters": {
  "background_b": 255,
  "background_g": 86,
  "background_r": 69,
  "holonomic": false,
  "qos_overrides./parameter_events.publisher.depth": 1000,
  "qos_overrides./parameter_events.publisher.durability": "volatile",
  "qos_overrides./parameter_events.publisher.history": "keep_last",
  "qos_overrides./parameter_events.publisher.reliability": "reliable",
  "start_type_description_service": true,
  "use_sim_time": false
 }
}
```

### 3. Change a parameter, from anywhere

In the run two parameters were set by another node, the way `ros2 param set /turtlesim background_r 10` does it.

```text
[pala_param_observer]: /turtlesim/parameter_event: seq 5
[pala_param_observer]: /turtlesim/parameter_event: seq 7
```

`kept/5.json`:

```json
{
 "at": "1796895314.671787615",
 "new": {},
 "changed": {
  "background_r": 10
 },
 "deleted": []
}
```

`at` is the node's own clock: when it says the change was made.

### 4. Read the log

Stop the server with Ctrl+C, then:

```bash
palimpsests pala verify ~/.config/palimpsests/serve.pala
palimpsests pala export ~/.config/palimpsests/serve.pala | grep '"kind_name":"TOOL_CALL'
```

```text
consistency: 18 records, chain intact
```

Trimmed to the fields that matter:

```text
seq 3  TOOL_CALL  tool_name /turtlesim/parameters        source reported-by-client
seq 5  TOOL_CALL  tool_name /turtlesim/parameter_event   source reported-by-client
seq 7  TOOL_CALL  tool_name /turtlesim/parameter_event   source reported-by-client
```

The log itself shows that the node's parameters were read once and changed twice, and in which order with everything else on the log. It does not hold the values.

### 5. Show what a change was

The log holds a keyed fingerprint of each report. The file the watcher kept is the value to check against it:

```bash
palimpsests pala payload-check ~/.config/palimpsests/serve.pala --seq 5 --value kept/5.json
```

```text
MATCH: the record at seq 5 commits to this value (keyed digest)
```

With `10` changed to `11` in the file:

```text
MISMATCH: the record at seq 5 does not commit to this value under this key
```

The start state is checked the same way, with `--seq 3 --value kept/3.json`.

### 6. If the server is not reachable

In a second run the server was stopped, the same two parameters were set, and the server was started again a few seconds later. The watcher tried again every second; two of its six error lines are shown, shortened.

```text
[pala_param_observer]: /turtlesim/parameters: seq 9
ERROR report failed, 1 waiting, will retry: Connection refused
ERROR report failed, 2 waiting, will retry: Connection refused
[pala_param_observer]: /turtlesim/parameter_event: seq 14
[pala_param_observer]: /turtlesim/parameter_event: seq 16
```

Both changes went on the record when the server came back, in the order they were made. The record's own time is then the time of the report: seq 14 was written 4.25 seconds after the change. The `at` in `kept2/14.json` is when the node says it happened, and the log commits to that value too.

A watcher that is stopped while reports are waiting loses them, and says how many.

## What it does not do

- **It does not say who changed the parameter.** ROS 2 does not put the caller in the event. The record says which node's parameter changed, to what, and when.
- **It sees what the node announces.** A node started with its parameter events switched off announces nothing. A value that code changes inside the node without going through the parameter interface is not a parameter change.
- **It watches the nodes you name.** A node must be running when the watcher starts, or its start state is not read and the watcher says so. A node that starts later was not tried.
- **It has a gap while it is not running.** Changes made then are not seen. At its next start it reads the parameters again: comparing that record with the last one shows that something changed, not when.
- **Parameters are not the software.** A new version of a node, a different launch file or a changed map is not a parameter event.
- **The record is a report from the watcher.** The log marks it `reported-by-client`. The node signs nothing.
- **It is not a safety function**, and nothing in the robot waits for it.
- **It was run with turtlesim only.** One node, integer parameters changed; no real robot, no Nav2, no parameter arrays or byte arrays in a change.

## Last checked

- 10 December 2026: palimpsests 0.16.1 from PyPI; ROS 2 Lyrical Luth from the RoboStack conda channel (Python 3.14, rmw_fastrtps_cpp), Ubuntu 24.04, turtlesim run headless. Two runs on one log, as on this page; the outputs shown are from them, with the timestamps of the watcher's lines removed.

## Reference

- [An audit trail for robots and autonomous machines](https://palimpsests.dev/robot-audit-trail/)
- [The watcher and its notes](https://github.com/Assault-Consulting/Palimpsests/tree/main/integrations/ros2)
- [Record the goals a ROS 2 robot was given](https://palimpsests.dev/runbook/ros2-action-audit-trail/)
