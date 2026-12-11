---
title: An audit trail for robots and autonomous machines
slug: robot-audit-trail
updated: 2026-12-11
description: A robot's bag keeps what flowed through it. An audit trail is the small record beside it that someone outside the team can check: what the machine was told to do, by whom, and how it ended.
eyebrow: Robots · audit trail
crumb: Audit trail for robots
seo_title: Robot audit trail: tamper-evident logs for ROS 2
seo_description: A log of what a robot was told to do and how it ended, checkable offline without reading its content. Run with ROS 2 and Nav2 in simulation. Open source.
---

## The question a bag does not answer

A robot on ROS 2 already records a great deal. A bag holds the camera frames, the scans, the velocity commands. When something goes wrong, the team replays it and finds out what happened.

A bag is written for the team. It does not answer three questions that someone outside the team asks.

- **What was the machine told to do, and by which code?** A goal is a decision. In a bag it is one message among millions.
- **How did it end?** Reached, failed, cancelled, or nobody knows.
- **Is this the record that was written at the time?** A bag is a file. A file can be edited or replaced, and nothing in it shows that.

An audit trail is a second, small record that answers those three. It does not replace the bag. It stands beside it, and it can hold the bag to account: [show that a rosbag was not changed after it was recorded](https://palimpsests.dev/runbook/rosbag-integrity/).

## What goes on the record

For each goal, two records: the goal and its end.

- **The goal**: which action, and a fingerprint of what was asked.
- **The end**: `ok`, `error` with the reason the commanding code was given, or `cancelled`. In the released version `cancelled` also closes a goal whose end nobody reported before the log was closed; read it there as "nobody said how this ended".
- **Who says so**: a record is marked with its source. The code that sent the goal and a watcher beside the action server are two parties, and their records are kept apart.
- **When**: a counter that always runs, and the date together with how far the clock can be believed.
- **The order**: every record carries a fingerprint of the one before it. Records cannot be removed, inserted or reordered without the fingerprints breaking.

The contents are not stored. What was asked goes in as a keyed fingerprint. The key stays with you. To prove one goal later you hand over its content and that record's key, and nothing else is revealed. See [verify without reading](https://palimpsests.dev/verify-without-reading/).

## Three places to keep the log

**In the code that sends goals.** A wrapper around the ROS 2 action client reports each goal before it is sent and its result when it comes. The record commits to the goal itself: where the robot was sent, not only that it was sent somewhere.

- [Record the goals a ROS 2 robot was given](https://palimpsests.dev/runbook/ros2-action-audit-trail/)

**Beside the action server.** A separate node watches the status topic every action server publishes. No code that sends goals is changed, and goals from any sender are recorded, including the navigator's own internal steps. It sees a goal's id and how it ended, not its content.

- [Record where a Nav2 robot was sent, and how it got there](https://palimpsests.dev/runbook/nav2-navigation-audit-trail/)

The same kind of watcher records what a node's parameters were at the start and every change to them after: a limit or a gain changed while the robot ran.

- [Record every change to a ROS 2 node's parameters](https://palimpsests.dev/runbook/ros2-parameter-changes/)

**In the controller itself.** The same record format written by C code with no heap and no operating system, about 4 KB on a Cortex-M, to a file or straight to flash. A controller that keeps its own log needs no computer beside it and no link to anything.

- [The C code, its tests and its limits](https://github.com/Assault-Consulting/Palimpsests/tree/main/embedded/pala)

The first two use the released package. The third is in the repository, with a component for ESP-IDF, and has not been run on a board.

## Without a network

For software in a data centre, a lost connection is a fault. For a machine it is an ordinary way to work, and sometimes the only one.

So nothing here depends on a service being reachable.

- **Writing** needs the machine and its storage. The log is a file, or a region of flash.
- **Checking** needs the file and a published format. It runs on a laptop with no connection, without your software, your account or your key.
- **A clock that cannot be trusted is recorded as such.** A machine with no time source says so in every record. It does not guess.

What does need a second party is proof that the end of the log was not cut off: a copy of the latest fingerprint kept where the owner of the log cannot change it. That copy can be made whenever a link exists. The log does not wait for it.

## What has been run, and on what

- **A wrapper around the action client**: ROS 2 Lyrical Luth, turtlesim, headless. Two goals, then a third with the commanding code killed half way.
- **A watcher beside the action server**: turtlesim, then Nav2 1.5.2 with its loopback simulation of a TurtleBot 3. Three navigation goals: one reached, one cancelled, one outside the map. The log holds each goal and the navigator's own planning and path-following steps.
- **A watcher on parameter changes**: turtlesim. The node's parameters at the start, then two changes made by another node; and the same two changes made while the server that keeps the log was stopped, recorded when it came back.
- **A bag put on the record**: a bag recorded with `ros2 bag record` while two goals ran, its files listed with their digests in the same log as the goals. One bit flipped in the bag afterwards showed.
- **The C code**: built with gcc and clang on Linux and compiled for Cortex-M0, M4 and M7. It reproduces the published test vectors byte for byte. Its storage for raw flash was run on a simulator that cuts the power during every program step.
- **The C code as a Zephyr module**: on Zephyr's native simulator with its simulated flash, eighty-two starts of the program, each ended by killing it. More than 84 000 records and 977 moves between two regions of flash, each run one chain with nothing missing.
- **The C code as an ESP-IDF component**: in Espressif's emulator of the ESP32, a log in two partitions through thirteen power-ups, each ended by killing the emulator. 301 records, one chain, nothing missing.

Not run: a real robot, a board, MoveIt 2, more than one middleware, more than one robot at a time. Each page above says the same about itself.

## What EU rules ask a machine to record

Regulation (EU) 2023/1230 on machinery applies from January 2027. Its Annex III asks for records, in three places.

- **Section 1.1.9**: the machine is to collect evidence of a legitimate or illegitimate intervention in its software, or of a modification of the software or its configuration.
- **Section 1.2.1 (f)**: a tracing log of data generated in relation to an intervention, and of the versions of safety software uploaded after the machine was placed on the market, enabled for five years after the upload.
- **Section 1.2.1, for control systems whose behaviour or logic is fully or partly self-evolving and that are designed to operate with varying levels of autonomy**: recording of data on the safety-related decision-making process of software-based safety systems, retained for one year after its collection.

The two records of section 1.2.1 are there, in the Regulation's words, exclusively to demonstrate the conformity of the machine, on a reasoned request from a competent national authority. The text is [on EUR-Lex](https://eur-lex.europa.eu/eli/reg/2023/1230/oj).

This log is not that record. It is not a safety component, and it has not been assessed against the Regulation or any harmonised standard. What it has is one property any such record is better for: a change to it shows, and the check needs no key and no trust in whoever kept it. Whether a requirement applies to your machine, and how you meet it, is for you and your conformity assessment.

## What it is not

- **Not a replacement for the bag.** It holds no sensor data and no messages. It is two records for each goal.
- **Not part of the control loop and not a safety function.** Nothing in the machine waits for it to decide what to do.
- **Not proof that the machine did what was reported.** A result of `ok` is a report that the action server said so.
- **Not proof that everything was reported.** A goal sent by code that reports nothing leaves no record with the wrapper. The watcher sees it, as an id and a status.
- **Not compliance.** A trail is evidence you can hand over. Meeting an obligation is still yours to do.

## Read next

- [What an inspector can check in a robot's log without your keys](https://palimpsests.dev/what-an-inspector-can-verify/)
- [An audit trail for a robot, in plain words](https://palimpsests.dev/notes/robot-audit-trail-ros2/)
- [The robotics profile of the record format](https://github.com/Assault-Consulting/Palimpsests/blob/main/docs/specs/pala-1/profiles/robotics.md)
- [PALA-1: the record format](https://palimpsests.dev/pala-1/)
- [Check a log for tampering](https://palimpsests.dev/runbook/detect-log-tampering/)
- [An audit trail for AI agents](https://palimpsests.dev/ai-agent-audit-trail/)

## Questions

### Does this replace rosbag?

No. A bag keeps what flowed through the robot and is what the team replays. This log keeps what the robot was told to do and how it ended, in a form someone else can check. They answer different questions and are kept side by side.

### Does it need a network connection?

No. The log is written on the machine and checked from the file alone, on any computer, with no connection. A link is needed only to keep a copy of the latest fingerprint somewhere else, and that can wait until one exists.

### Can someone who holds the log read where the robot was sent?

No. What was asked is stored as a keyed fingerprint, and the key stays with you. They can check that the log is whole and in order. To show them one goal, you give its content and that record's key.

### Has it been run on a real robot?

No. It was run with ROS 2 and Nav2 in simulation, and the C code on Linux and on a flash simulator. Nothing on this page was run on a robot or on a board.

### Does it make a machine conform to the EU Machinery Regulation?

No. It is a log whose changes show and that anyone can check. It is not a safety component and has not been assessed against the Regulation.
