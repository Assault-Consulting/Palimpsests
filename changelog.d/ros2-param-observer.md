### Added

- **`integrations/ros2/pala_param_observer.py`: a ROS 2 node's
  parameters and every change to them, on the record.** A node of its
  own: it reads the parameters of the nodes it is given when it starts,
  then reports each message about them on `/parameter_events` through
  `POST /v1/pala/events`, with the node's own time of the change. The
  chain commits to the values and holds none; `--keep DIR` writes what
  was reported, for `pala payload-check`. A report that cannot be made
  is kept and retried in order. Run with turtlesim on ROS 2 Lyrical,
  including with the server stopped while parameters changed. It does
  not know who made a change.
- Site: a runbook page, "Record every change to a ROS 2 node's
  parameters", with those runs.
