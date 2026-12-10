---
title: An audit trail for a robot: what a ROS 2 robot was told to do
slug: robot-audit-trail-ros2
date: 2026-12-08
description: A robot's bag records what flowed through it. It does not show, to someone outside the team, which goal was sent and how it ended. We tried a small log for exactly that, on ROS 2.
tags: robotics, ros2, audit-trail
seo_title: An audit trail for a ROS 2 robot, in plain words
seo_description: What a tamper-evident log adds to a ROS 2 robot beside its bag: which goal was sent, by which code, how it ended. One run on turtlesim, with its limits.
page: /integrations/
related: recording-agent-tool-calls, what-makes-an-audit-log-tamper-evident, ai-on-small-devices-and-the-log-they-keep
---

A robot that runs on ROS 2 already records a great deal. A bag holds the camera frames, the laser scans, the velocity commands, every message on every topic you chose to keep. When something goes wrong, the team replays the bag and finds out what happened.

That works inside the team. It works less well when the question comes from outside: a customer, an insurer, an inspector after an incident. They ask something narrower than "what flowed through the robot". They ask **what the robot was told to do, by what, and how that ended** — and whether the record could have been edited since.

A bag does not answer the last part. It is a file. Whoever holds it can cut it, re-record it or replace it, and nothing in the file shows that this happened.

## The same question as for a software agent

We build PALA-1, a format for logs in which every record carries a fingerprint of the one before it. Change, remove or reorder a record and the chain no longer checks. Until now we used it for AI agents in software: an agent calls a tool, the log notes the call and what came back.

A robot is told what to do in much the same shape. In ROS 2 the long-running commands are **actions**: a node sends a goal ("rotate to this heading", "drive to this pose", "pick this object"), the robot works on it, and a result comes back with a status: succeeded, aborted or cancelled.

A goal and its result are a call and its answer. So we tried the simplest thing: record each action goal the way we record a tool call.

## What we ran

One Python file sits beside the node that commands the robot. It wraps the ordinary action client. Before a goal is sent, it reports the goal to a small server that keeps the log; when the result arrives, it reports that too. Nothing changes in the robot, in ROS 2 or in the log format.

We ran it with ROS 2 Lyrical Luth and turtlesim, the simulated turtle every ROS tutorial starts with. Two goals: turn to one heading, then turn to another and cancel halfway. The log afterwards held four records:

- goal sent to `/turtle1/rotate_absolute`; result: ok;
- goal sent to `/turtle1/rotate_absolute`; result: cancelled.

Each record says when, in what order, and who reported it. The chain verified.

## The log does not hold the goal

This part surprises people. The log does not contain "rotate to 1.5 radians". It contains a fingerprint of that goal, made with a key that is kept apart from the log.

That is deliberate. A goal can hold a place, a person's name, a customer's order. A log you may have to show to an outsider should not carry all of that. What it carries is enough to **prove a goal later**: you produce the goal you say was sent, and anyone can check that record 3 commits to exactly that value. We did: the true goal matched, and a goal with 1.6 in place of 1.5 did not.

So the bag and the log do different jobs. The bag holds the content and can be as large as it needs to be. The log is small, two records per goal, and says the content has not changed since.

## What went wrong, and why we are keeping it in

We killed the commanding program one second after it sent a goal. The log then held a goal with no result, which was true. But when the server was stopped, it closed that goal as "cancelled". The turtle had finished the turn.

For a chat program, closing an unanswered call that way is reasonable. For a machine that moves, it is a false statement: nobody cancelled anything, and the motion completed. The honest entry is "nobody reported how this ended". We intend to change that, and the page that describes the run says so.

It is a small example of why robots are a harder audience than software. A wrong word in a log about a file read is an annoyance. A wrong word about whether an arm stopped is not.

## What this is not

- **Not a replacement for the bag.** No topics, no sensor data, no feedback messages.
- **Not part of the control loop, and not a safety function.** The report is an ordinary network request made before the goal is sent. It is far too slow, and too unproven, to sit where real-time decisions are made.
- **Not the robot's own testimony.** The log holds what the commanding code reported. A goal sent by some other node leaves no record.
- **Not tested on a robot.** One simulator, one kind of action, one afternoon. No navigation stack, no arm, no microcontroller.

## Why look at this now

Robots are getting planners that decide for themselves which goal to send next, often with a language model in the loop. "Why did it do that?" is becoming a question people outside the engineering team will ask, and rules for machinery in the EU change in January 2027, when Regulation (EU) 2023/1230 starts to apply. What it asks a machine to record is summarised on the page [an audit trail for robots and autonomous machines](https://palimpsests.dev/robot-audit-trail/).

What we can say today is narrower: a ROS 2 action fits a tamper-evident log without changing either, and it took one file.

- [The run, step by step, with its output](https://palimpsests.dev/runbook/ros2-action-audit-trail/)
- [The file, and what it does not do](https://github.com/Assault-Consulting/Palimpsests/tree/main/integrations/ros2)
- [How the same log is kept for a software agent](https://palimpsests.dev/runbook/how-to-log-what-an-ai-agent-did/)
