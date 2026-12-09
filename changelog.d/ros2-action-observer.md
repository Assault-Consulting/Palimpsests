### Added

- **`integrations/ros2/pala_action_observer.py`: ROS 2 action goals
  recorded from beside the action server.** A node of its own that
  listens to the status topic every action server publishes and reports
  each goal it sees and how it ended, whoever sent it and without a
  change to that code. It sees a goal's id and status, not its content,
  so a record commits to the id. Checked with ROS 2 Lyrical Luth and
  turtlesim against palimpsests 0.16.1: three goals from an ordinary
  action client, and an observer started after goals had ended. Not on a
  robot.

### Documentation

- The runbook page on ROS 2 gains a step for the observer, with the
  output of that run, and the integration's README sets the two ways
  side by side: what each records and what each cannot see.
