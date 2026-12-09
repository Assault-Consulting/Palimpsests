### Documentation

- **A runbook page on Nav2**, `/runbook/nav2-navigation-audit-trail/`:
  every navigation goal a robot receives and the planning and
  path-following steps the navigator runs for it, recorded with nothing
  in Nav2 changed. With the output of a run on Nav2 1.5.2 and its
  loopback simulator against palimpsests 0.16.1: a goal reached, one
  cancelled on the way, one outside the map that failed at planning. It
  says what the log does not tie together and that no robot, sensor or
  obstacle was involved. `integrations/ros2/example_nav2.py` is the
  commander of that run.
