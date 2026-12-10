---
title: Show that a rosbag was not changed after it was recorded
slug: rosbag-integrity
group: record
order: 10
updated: 2026-12-10
description: A bag is a set of files, and nothing in it shows a later edit. Put a list of its files and their digests on a log that shows any change, and check the bag against it afterwards.
next: ros2-action-audit-trail, nav2-navigation-audit-trail, detect-log-tampering
seo_title: Rosbag integrity: show a bag was not changed
seo_description: Record the SHA-256 of every file of a rosbag2 bag in a tamper-evident log, then check the bag against it. One changed byte shows. Run on ROS 2 Lyrical.
---

A bag holds what flowed through the robot: every message on the topics you chose to keep. After an incident it is the first thing anyone asks for. It is also a directory of ordinary files. One byte changed in it a week later leaves no trace in the bag itself.

This page puts a short list on a second record: the bag's files, their sizes and their SHA-256 digests. The bag stays where it is and is not changed. Afterwards anyone with the bag and the log can check that the bag is the one that was recorded.

## You need

- A bag that the recorder has closed. This page was run with `ros2 bag record` on ROS 2 Lyrical Luth, MCAP storage.
- Python 3.11 or newer for the server that keeps the log. It can be another machine.
- The file [`pala_bag_digest.py`](https://github.com/Assault-Consulting/Palimpsests/blob/main/integrations/ros2/pala_bag_digest.py). It uses the standard library only and does not need ROS 2.

## Steps

### 1. Start the server that keeps the log

```bash
pip install 'palimpsests[serve]'
export PALIMPSESTS_ALLOW_UNENCRYPTED_AUDIT=1
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
palimpsests serve
```

The log is the file `~/.config/palimpsests/serve.pala`. If you already record the robot's goals as on the page [record the goals a ROS 2 robot was given](https://palimpsests.dev/runbook/ros2-action-audit-trail/), use the same server: the bag goes on the same log as the goals it covers.

### 2. Record a bag as usual

```bash
ros2 bag record -o bagrun --topics /turtle1/pose /turtle1/cmd_vel
```

Stop it with Ctrl+C. In the run for this page two goals were sent to turtlesim while it recorded, through the reporting client of the page above.

```text
bagrun/0_bagrun_2026_12_10-09_01_52.mcap   64170 bytes
bagrun/metadata.yaml                        1325 bytes
```

### 3. Put the bag on the record

```bash
export PALIMPSESTS_SERVE_API_KEY=choose-a-long-random-string
python3 pala_bag_digest.py seal bagrun
```

```text
sealed bagrun: 2 files, 65495 bytes, record seq 7
the list is in bagrun.files.json
```

The list is kept beside the bag:

```json
{
 "files": [
  {
   "path": "0_bagrun_2026_12_10-09_01_52.mcap",
   "bytes": 64170,
   "sha256": "4a9fbe8d57373ca1bf1c24b81dd06ee6e75395de9195bb9a1d46857b615cae33"
  },
  {
   "path": "metadata.yaml",
   "bytes": 1325,
   "sha256": "2caa998f98977b4b6e8d7f4accf143641c88cffe25a46d940723373e46b62541"
  }
 ]
}
```

The log does not hold this list. It holds a keyed fingerprint of it, in the record at seq 7.

### 4. Read the log

Stop the server with Ctrl+C, then:

```bash
palimpsests pala verify ~/.config/palimpsests/serve.pala
palimpsests pala export ~/.config/palimpsests/serve.pala | grep '"kind_name":"TOOL_'
```

```text
consistency: 10 records, chain intact
```

Six lines, trimmed to the fields that matter. The two goals, then the bag that was recording while they ran:

```text
seq 3  TOOL_CALL    tool_name /turtle1/rotate_absolute   source reported-by-client
seq 4  TOOL_RESULT  ref_seq 3   outcome ok               source reported-by-client
seq 5  TOOL_CALL    tool_name /turtle1/rotate_absolute   source reported-by-client
seq 6  TOOL_RESULT  ref_seq 5   outcome cancelled        source reported-by-client
seq 7  TOOL_CALL    tool_name rosbag2/bag                source reported-by-client
seq 8  TOOL_RESULT  ref_seq 7   outcome ok               source reported-by-client
```

### 5. Check the bag later

Two checks, and they answer different questions.

Is the bag what the list says?

```bash
python3 pala_bag_digest.py check bagrun
```

```text
bagrun: 2 files, all as listed in bagrun.files.json
```

Is the list the one that went on the record?

```bash
palimpsests pala payload-check ~/.config/palimpsests/serve.pala --seq 7 --value bagrun.files.json
```

```text
MATCH: the record at seq 7 commits to this value (keyed digest)
```

Or both at once, with no list kept: make the list again from the bag as it is now, and ask the log.

```bash
python3 pala_bag_digest.py list bagrun > now.json
palimpsests pala payload-check ~/.config/palimpsests/serve.pala --seq 7 --value now.json
```

The list does not name the directory. In the run the bag was renamed and moved, and the answer was still MATCH.

### 6. What a change looks like

One bit was flipped in the MCAP file, at byte 30000.

```text
$ python3 pala_bag_digest.py check bagrun
changed  0_bagrun_2026_12_10-09_01_52.mcap
bagrun: 1 of 2 files differ from bagrun.files.json
```

```text
$ python3 pala_bag_digest.py list bagrun > now.json
$ palimpsests pala payload-check ~/.config/palimpsests/serve.pala --seq 7 --value now.json
MISMATCH: the record at seq 7 does not commit to this value under this key
```

Someone who changes the bag can also rewrite `bagrun.files.json` to agree with it. Then the first check passes and the second does not: the list no longer matches the log, and the log shows any change to itself.

`ros2 bag info` printed the same summary for the changed bag, 854 messages. It reads the bag's metadata, and the metadata was not touched.

## What it does not do

- **It does not show that the bag is true.** The recorder wrote what it received. The list says these are the files that existed when the bag was put on the record.
- **It covers nothing before that moment.** A bag changed between the end of recording and `seal` is recorded as changed. Run `seal` as soon as the recorder stops.
- **It works on whole files.** A change shows which file differs, not which message. A bag still being recorded cannot be put on the record.
- **The record is a report from the tool.** The log marks it `reported-by-client`: the server took the list as given and did not read the bag.
- **Anything that rewrites the files changes the digests.** Compressing, reindexing or converting a bag afterwards gives a different list. Put the result on the record again, as a new record.
- **The check needs the log's key for that record.** The key stays with you. To let someone else check one bag without your keys, see [prove what an AI agent did, one action at a time](https://palimpsests.dev/runbook/prove-what-an-ai-agent-did/).
- **It was run on one small bag.** Two files, 64 KB, MCAP. A bag split across several files, the SQLite storage and a multi-gigabyte bag were not tried. The digest is read in blocks, so size should cost time and not memory.

## Last checked

- 10 December 2026: palimpsests 0.16.1 from PyPI; ROS 2 Lyrical Luth from the RoboStack conda channel (ros2bag 0.33.4, MCAP storage, Python 3.14), Ubuntu 24.04, turtlesim run headless. The outputs shown are from that run.

## Reference

- [An audit trail for robots and autonomous machines](https://palimpsests.dev/robot-audit-trail/)
- [The tool and its notes](https://github.com/Assault-Consulting/Palimpsests/tree/main/integrations/ros2)
- [Check a log for tampering](https://palimpsests.dev/runbook/detect-log-tampering/)
