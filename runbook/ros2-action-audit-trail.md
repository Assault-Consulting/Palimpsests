---
title: Keep an audit trail of the goals sent to a ROS 2 robot
slug: ros2-action-audit-trail
group: record
order: 8
updated: 2026-12-09
description: One file beside the node that commands the robot, and every action goal and how it ended lands in a log that cannot be changed without the change showing.
next: nav2-navigation-audit-trail, prove-what-an-ai-agent-did, detect-log-tampering
seo_title: ROS 2 audit trail: log every action goal
seo_description: Log every ROS 2 action goal and its result in a tamper-evident log. One Python file beside the commanding node; checked with Lyrical and turtlesim.
---

A ROS 2 robot is told what to do through actions: a node sends a goal, the robot works on it, a result comes back with a status. A bag records what flowed on the topics. It does not answer "which goal was sent, by this code, and how did it end" in a form that somebody outside your team can check.

This page records each goal and its result in a log that shows any later change. It uses turtlesim, so you can try it with no robot.

## You need

- ROS 2 with rclpy. This page was run on Lyrical Luth.
- Python 3.11 or newer for the server that keeps the log. It can be another machine.
- The file [`pala_action_reporter.py`](https://github.com/Assault-Consulting/Palimpsests/blob/main/integrations/ros2/pala_action_reporter.py), placed beside your node.

## Steps

### 1. Start the server that keeps the log

```bash
pip install 'palimpsests[serve]'
export PALIMPSESTS_ALLOW_UNENCRYPTED_AUDIT=1
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
palimpsests serve
```

The log is the file `~/.config/palimpsests/serve.pala`.

### 2. Send goals through the reporting client

In the shell where ROS 2 is set up, start turtlesim and set the same key:

```bash
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
ros2 run turtlesim turtlesim_node
```

In your node, use `ReportingActionClient` in place of the action client. `send` reports the goal, sends it, waits for the result and reports that.

```python
import rclpy
from turtlesim_msgs.action import RotateAbsolute
from pala_action_reporter import ReportingActionClient

rclpy.init()
node = rclpy.create_node("commander")
client = ReportingActionClient(node, RotateAbsolute, "/turtle1/rotate_absolute")

client.send(RotateAbsolute.Goal(theta=1.5))
client.send(RotateAbsolute.Goal(theta=-1.5), cancel_after=0.5)
```

The first goal completes. The second is cancelled after half a second.

```text
reported goal   {"theta": 1.5} -> {'id': 'd6118690…', 'seq': 3, 'record_hash': 'ce425b74…'}
reported result {"delta": -1.4880000352859497} status 4 -> {'id': 'd6118690…', 'record_hash': 'f3bac6ce…'}
reported goal   {"theta": -1.5} -> {'id': '98974121…', 'seq': 5, 'record_hash': 'af37bdf5…'}
reported result {"delta": 0.4959999918937683} status 5 -> {'id': '98974121…', 'record_hash': '4531fbb5…'}
```

### 3. Read the log

Stop the server with Ctrl+C, then:

```bash
palimpsests pala verify ~/.config/palimpsests/serve.pala
palimpsests pala export ~/.config/palimpsests/serve.pala | grep '"kind_name":"TOOL_'
```

```text
consistency: 8 records, chain intact
```

Four lines, trimmed to the fields that matter:

```text
seq 3  TOOL_CALL    tool_name /turtle1/rotate_absolute              source reported-by-client
seq 4  TOOL_RESULT  ref_seq 3   outcome ok                          source reported-by-client
seq 5  TOOL_CALL    tool_name /turtle1/rotate_absolute              source reported-by-client
seq 6  TOOL_RESULT  ref_seq 5   outcome cancelled                   source reported-by-client
```

The status of the goal became the outcome: succeeded is `ok`, aborted is `error`, cancelled is `cancelled`.

### 4. Check a goal against the log

The log does not hold the goal. It holds a fingerprint of it. To show that record 3 was the goal `theta = 1.5`, write the goal to a file exactly as it was reported and ask:

```bash
echo '{"theta": 1.5}' > goal.json
palimpsests pala payload-check ~/.config/palimpsests/serve.pala --seq 3 --value goal.json
```

```text
MATCH: the record at seq 3 commits to this value (keyed digest)
```

With `{"theta": 1.6}` in the file:

```text
MISMATCH: the record at seq 3 does not commit to this value under this key
```

To let another person make this check without your keys, see the page on proving one action, linked below.

### 5. Or record goals without changing the commander

The steps above record what your own code sends. A second file, [`pala_action_observer.py`](https://github.com/Assault-Consulting/Palimpsests/blob/main/integrations/ros2/pala_action_observer.py), records goals from beside the action server, whoever sent them. Every action server publishes the status of its goals on a hidden topic, and the observer listens to it:

```bash
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
python pala_action_observer.py /turtle1/rotate_absolute
```

Three goals were then sent by an ordinary action client that knows nothing of any log: one completed, one was cancelled, one completed. The observer printed, and the log held:

```text
/turtle1/rotate_absolute goal 2e645643 status 2: [3]
/turtle1/rotate_absolute goal 2e645643 status 4: ['-']
/turtle1/rotate_absolute goal 948839ad status 2: [5]
/turtle1/rotate_absolute goal 948839ad status 5: ['-']
/turtle1/rotate_absolute goal f2a3ddad status 2: [7]
/turtle1/rotate_absolute goal f2a3ddad status 4: ['-']
```

```text
seq 3  TOOL_CALL    tool_name /turtle1/rotate_absolute   source reported-by-client
seq 4  TOOL_RESULT  ref_seq 3   outcome ok
seq 5  TOOL_CALL    tool_name /turtle1/rotate_absolute   source reported-by-client
seq 6  TOOL_RESULT  ref_seq 5   outcome cancelled
seq 7  TOOL_CALL    tool_name /turtle1/rotate_absolute   source reported-by-client
seq 8  TOOL_RESULT  ref_seq 7   outcome ok
```

The observer sees a goal's id and its status, not what the goal asked for. So each record commits to the id, and that is what can be checked later:

```bash
echo '{"goal_id":"2e64564378574b7c899fbafe74638fae"}' > goal-id.json
palimpsests pala payload-check ~/.config/palimpsests/serve.pala --seq 3 --value goal-id.json
```

```text
MATCH: the record at seq 3 commits to this value (keyed digest)
```

Use the reporting client when you need the log to commit to the goal itself. Use the observer when you cannot change the code that sends goals, or want a record that does not depend on it.

## What it does not do

- **It does not record topics.** Sensor data, velocity commands and feedback stay in your bag. This is a log of decisions, and it is small: two records for each goal.
- **It is not part of the control loop and not a safety function.** Each report is a blocking HTTP request made before the goal is sent. If the report fails, the goal is not sent and your code gets the exception.
- **The reporting client records what the commanding code said, not what the robot did.** A goal sent by another node or from the command line leaves no record with it. The observer records those too, but it sees only a goal's id and status, and it stamps a record when it sees the status, not when the goal was accepted. The action server signs nothing.
- **A commander that dies in the middle leaves a misleading end.** In the run for this page the commander was killed one second after sending a goal. The log held the call with no result, which is true. When the server was stopped, it closed that call as `cancelled`. turtlesim had finished the rotation. Read `cancelled` on a call with no reported result as "nobody reported how this ended".
- **Numbers must be written as they were reported.** A `float32` field arrives as a longer number: the result above is `-1.4880000352859497`, and `-1.488` in the file gives MISMATCH.
- **It was not run on a robot.** turtlesim only: no Nav2, no MoveIt 2, no real-time constraints, one middleware.

## Last checked

- palimpsests 0.16.1 from PyPI and ROS 2 Lyrical Luth from the RoboStack conda channel (Python 3.14, rmw_fastrtps_cpp), Ubuntu 24.04, turtlesim run headless. The outputs shown are from these runs.
- 8 December 2026: the reporting client, two goals as in steps 2 to 4, then a third with the commander killed.
- 9 December 2026: the observer, three goals from an ordinary action client as in step 5; then started after three goals had ended, which it recorded when it started, with a fourth sent afterwards.

## Reference

- [An audit trail for robots and autonomous machines](https://palimpsests.dev/robot-audit-trail/)
- [The reporting client and its notes](https://github.com/Assault-Consulting/Palimpsests/tree/main/integrations/ros2)
- [How to log what an AI agent did, from your own code](https://palimpsests.dev/runbook/how-to-log-what-an-ai-agent-did/)
- [The server's reporting routes, field by field](https://github.com/Assault-Consulting/Palimpsests/blob/v0.16.1/docs/SERVE-SURFACE.md)
