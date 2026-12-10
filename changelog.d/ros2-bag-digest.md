### Added

- **`integrations/ros2/pala_bag_digest.py`: a rosbag2 bag on the
  record.** It lists a closed bag's files with their sizes and SHA-256
  digests and reports the list through `POST /v1/pala/events`, so the
  chain commits to it beside the goals the bag covers. `check` compares
  the bag with the list afterwards and `list` prints it for
  `pala payload-check`. Standard library only. Run with `ros2 bag
  record` on ROS 2 Lyrical: one bit flipped in the bag showed against
  both the list and the chain. Whole files from the moment of sealing;
  not messages, and not the time before.
- Site: a runbook page, "Show that a rosbag was not changed after it was
  recorded", with that run.
