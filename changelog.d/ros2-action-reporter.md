### Added

- **`integrations/ros2/`: a ROS 2 action goal and its result as a
  `TOOL_CALL` / `TOOL_RESULT` pair.** One file beside the commanding
  node, `pala_action_reporter.py`, wraps rclpy's action client and
  reports to `POST /v1/pala/events`: the action's name, digests of the
  goal and of the result, and the goal's final status as the outcome.
  Nothing in the package or the format changed. Checked with ROS 2
  Lyrical Luth and turtlesim; not on a robot.

### Documentation

- **A runbook page**, `/runbook/ros2-action-audit-trail/`: a log of the
  goals sent to a ROS 2 robot, with the output of a real run on
  palimpsests 0.16.1 — a goal that completed, one that was cancelled, a
  commander killed in the middle, and a goal checked against the log
  with `pala payload-check`.
- **A note in plain words**, `/notes/robot-audit-trail-ros2/`: what a
  tamper-evident log adds to a ROS 2 robot beside its bag, what the
  turtlesim run showed, and what it does not cover.
- The home page states the OpenSSF Scorecard as read on 8 December 2026
  (9.0 of 10; it said 8.4 on 26 November).
