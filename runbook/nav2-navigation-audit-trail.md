---
title: Keep an audit trail of where a Nav2 robot was sent and what it did
slug: nav2-navigation-audit-trail
group: record
order: 9
updated: 2026-12-09
description: Record every navigation goal a Nav2 robot receives, and the planning and path-following steps the navigator runs for it, in a log that shows any later change. Nothing in Nav2 is modified.
next: ros2-action-audit-trail, prove-what-an-ai-agent-did, detect-log-tampering
seo_title: Nav2 audit trail: log navigation goals and steps
seo_description: Log every Nav2 navigation goal with its planning and path-following steps in a tamper-evident log. No change to Nav2; run with the loopback simulator.
---

A robot that navigates with Nav2 takes a goal — go to this pose — and breaks it into steps of its own: compute a path, follow the path, recover if something goes wrong. Each of those is a ROS 2 action. After an incident the questions are: where was the robot sent, what did the navigator decide to do about it, and where did it stop succeeding?

This page records the goal and the navigator's own steps in one log, without changing anything in Nav2. It uses the simulator that ships with Nav2, so you can try it with no robot.

## You need

- ROS 2 with Nav2 and its bringup package. This page was run on Lyrical Luth with Nav2 1.5.2.
- Python 3.11 or newer for the server that keeps the log.
- Two files from [the ROS 2 integration](https://github.com/Assault-Consulting/Palimpsests/tree/main/integrations/ros2): `pala_action_observer.py` and `pala_action_reporter.py`. The first is enough on its own.

## Steps

### 1. Start the server that keeps the log

```bash
pip install 'palimpsests[serve]'
export PALIMPSESTS_ALLOW_UNENCRYPTED_AUDIT=1
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
palimpsests serve
```

### 2. Start Nav2 and the observer

In a shell where ROS 2 is set up:

```bash
ros2 launch nav2_bringup tb3_loopback_simulation_launch.py use_rviz:=False headless:=True
```

In another, with the same key set:

```bash
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
python pala_action_observer.py /navigate_to_pose /compute_path_to_pose /follow_path /spin /backup /wait
```

The observer listens to the status each action server publishes. `/navigate_to_pose` is the goal given to the robot. The others are what the navigator calls on its own: the planner, the controller and three recovery behaviours.

### 3. Send goals

Send goals any way you already do. For this page a small commander sent three, through the reporting client so that its own account is in the log too: one to a pose the robot reached, one that was cancelled two seconds in, and one to a pose far outside the map.

```text
commander: goal (-1.0, -0.5) status 4
commander: goal (1.5, 0.5) status 5
commander: goal (100.0, 100.0) status 6
```

The third result came back with Nav2's own reason: `GridBasedplugin failed to plan … "Goal Coordinates of(100.000000, 100.000000) was outside bounds"`.

### 4. Read the log

Stop the server with Ctrl+C, then:

```bash
palimpsests pala verify ~/.config/palimpsests/serve.pala
palimpsests pala export ~/.config/palimpsests/serve.pala | grep '"kind_name":"TOOL_'
```

```text
consistency: 26 records, chain intact
```

The first goal, trimmed to the fields that matter:

```text
seq 3   TOOL_CALL    /navigate_to_pose        the commander's own report
seq 4   TOOL_CALL    /navigate_to_pose        the observer: the navigator accepted a goal
seq 5   TOOL_CALL    /compute_path_to_pose    the navigator asked the planner for a path
seq 6   TOOL_CALL    /follow_path             the navigator gave the path to the controller
seq 7   TOOL_RESULT  ref_seq 5   outcome ok
seq 8   TOOL_RESULT  ref_seq 6   outcome ok
seq 9   TOOL_RESULT  ref_seq 3   outcome ok
seq 10  TOOL_RESULT  ref_seq 4   outcome ok
```

The cancelled goal: the path was computed, following it was cancelled, and so was the goal.

```text
seq 13  TOOL_CALL    /compute_path_to_pose
seq 14  TOOL_CALL    /follow_path
seq 15  TOOL_RESULT  ref_seq 13  outcome ok
seq 17  TOOL_RESULT  ref_seq 14  outcome cancelled
seq 19  TOOL_RESULT  ref_seq 12  outcome cancelled
```

The goal outside the map: the planner failed, nothing was given to the controller, and the goal ended in error.

```text
seq 20  TOOL_CALL    /navigate_to_pose
seq 21  TOOL_CALL    /compute_path_to_pose
seq 22  TOOL_RESULT  ref_seq 21  outcome error
seq 24  TOOL_RESULT  ref_seq 20  outcome error
```

That last block is the answer to "where did it stop succeeding": at planning, before the robot was asked to move.

### 5. Check a goal against the log

The commander's record commits to the goal itself. To show that record 3 was the goal to (-1.0, -0.5), write the goal exactly as it was reported and ask:

```bash
palimpsests pala payload-check ~/.config/palimpsests/serve.pala --seq 3 --value goal.json
```

```text
MATCH: the record at seq 3 commits to this value (keyed digest)
```

With `y` changed from -0.5 to -0.6 in the file:

```text
MISMATCH: the record at seq 3 does not commit to this value under this key
```

The observer's records commit to a goal's id only: it does not see where the robot was sent.

## What it does not do

- **It does not tie the steps to the goal.** Planning and path-following follow the goal in the log, in order; no record says "this path was computed for that goal". With one goal at a time the order is enough. With several robots or overlapping goals it is not.
- **It does not tie the commander's record to the observer's.** Records 3 and 4 above are two accounts of one goal, from two parties. Nothing in the log says so but their order.
- **The observer sees ids and statuses, not content.** The path that was computed, the velocities sent to the wheels and the reason for a failure are not in its records. The reason above came from the commander's result.
- **It records actions only.** A navigator's decisions that are not actions — which branch of its behaviour tree ran, a costmap update, a parameter change — leave no record.
- **It is not part of the control loop and not a safety function.**
- **It was run in a simulator that moves the robot exactly as commanded.** No sensors, no obstacles, no physics, no real robot; the recovery behaviours were watched and were not triggered.

## Last checked

- 9 December 2026: palimpsests 0.16.1 from PyPI; ROS 2 Lyrical Luth and Nav2 1.5.2 from the RoboStack conda channel (Python 3.14, rmw_fastrtps_cpp), Ubuntu 24.04; the TurtleBot 3 loopback simulation of `nav2_bringup`, headless. Three goals as on this page; the outputs shown are from that run.

## Reference

- [An audit trail for robots and autonomous machines](https://palimpsests.dev/robot-audit-trail/)
- [The observer, the reporting client and their limits](https://github.com/Assault-Consulting/Palimpsests/tree/main/integrations/ros2)
- [The same for one action, step by step](https://palimpsests.dev/runbook/ros2-action-audit-trail/)
- [Nav2 documentation](https://docs.nav2.org/)
