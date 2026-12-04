---
title: EU AI Act log retention: who keeps the logs, and for how long
slug: eu-ai-act-log-retention
date: 2026-12-04
description: The EU AI Act's record-keeping rules for high-risk AI systems, read article by article: six months is a floor, it falls on whoever controls the logs, and it starts in December 2027.
tags: eu-ai-act, log-retention, record-keeping
seo_title: EU AI Act log retention: six months, and who keeps them
seo_description: EU AI Act logging requirements for high-risk AI systems: Articles 12, 19 and 26(6), the six-month minimum, who keeps the logs, and the 2027 dates.
page: /eu-ai-act-article-12/
related: eu-ai-act-article-12-self-hosted-ai, ai-logging-standards-24970-18229
---

The EU AI Act says high-risk AI systems must keep logs. Ask how long, and most answers say "six months". That is true and leaves out most of what matters: six months is the least, not the most; it falls on two different parties; and it covers only the logs each of them actually holds.

This note reads the record-keeping rules for high-risk AI systems article by article. It was checked against the consolidated text of the Act on 4 December 2026. It is not legal advice.

## The short answer

- **How long:** for a period that fits what the system is for, and **at least six months**.
- **Who:** the provider of the system, and the organisation that deploys it. Each keeps the logs that are under its own control.
- **Unless:** another EU or national law says otherwise. The Act names data protection law in particular.
- **From when:** 2 December 2027 for high-risk systems listed in Annex III, 2 August 2028 for AI built into products covered by Annex I.
- **Only for high-risk systems.** These articles do not apply to other AI systems.

## Three articles, three different duties

People quote "Article 12" for all of this. The retention period is not in Article 12.

**Article 12 is about the system.** A high-risk AI system must technically allow events to be recorded automatically, over the whole lifetime of the system. The logs must make the system's working traceable enough for three purposes: to spot situations where the system may present a risk or has been substantially modified, to support the provider's monitoring after the system is on the market, and to let the deployer monitor how it operates. Article 12 says what the system must be able to do. It does not say who keeps the result, or for how long.

**Article 19 is about the provider.** The provider keeps the automatically generated logs, as far as those logs are under its control, for a period appropriate to the intended purpose of the system and for at least six months, unless other applicable EU or national law provides otherwise.

**Article 26(6) is about the deployer.** The deployer, meaning the organisation that uses the system, keeps the logs under the same terms: as far as they are under its control, for a period appropriate to the intended purpose, at least six months, unless other law provides otherwise.

So there are two keepers, and the same sentence written twice.

## Six months is a floor

The wording is "a period appropriate to the intended purpose of the high-risk AI system, of at least six months". The first half is the rule. The second half is the minimum.

A system whose decisions can be challenged a year later, or whose effects show slowly, has an appropriate period longer than six months. The Act does not give a number for those cases. The provider and the deployer have to choose one and be able to explain it.

Two things can move the period:

- **Other law can set a different one.** Rules for a particular sector may require records for years. Where they do, they decide.
- **Data protection law pulls the other way.** If the logs hold personal data, keeping them "just in case" for longer than needed is its own problem. The Act says so in the same sentence, by pointing at data protection law.

Financial institutions get a line of their own in both articles: they keep the logs as part of the records they already keep under financial services law.

## "Under their control" decides who holds what

Both duties cover logs only "to the extent such logs are under their control". Where the system runs decides what that means.

- **The deployer runs the system on its own machines.** The logs are written there and stay there. The deployer holds them and has the retention duty. The provider may hold nothing.
- **The provider runs the system as a service.** The logs are written on the provider's side. The provider holds them. The deployer has to make sure it can get what it needs, because its own duties (monitoring, reporting incidents) depend on those logs.
- **Both hold a part.** Then both keep their part.

This is worth settling in the contract before the first log line is written. "Who holds the logs, for how long, and how does the other side get a copy" is a question with a different answer for every deployment.

## Logs are not among the ten-year documents

Article 18 makes providers keep certain documents for ten years after the system is placed on the market: the technical documentation, the quality management documentation, the declaration of conformity, and the decisions of notified bodies. Logs are not in that list. Their period is the one in Article 19.

So a provider keeps a description of how the system logs for ten years, and the logs themselves for the appropriate period.

## Who can ask to see them

Under Article 21, a competent authority can make a reasoned request, and the provider must then give it access to the automatically generated logs, again as far as they are under the provider's control. What the authority learns is covered by the Act's confidentiality rules.

A log that has to be shown to an authority should be in a state you are willing to show. That is a practical reason to keep content out of it, which the last sections come back to.

## When the duties start

The dates were moved in 2026. Regulation (EU) 2026/1744, known as the Digital Omnibus on AI, was published on 24 July 2026 and entered into force on 27 July 2026. As amended, Article 113 says the rules for high-risk systems apply from:

- **2 December 2027** for systems that are high-risk under Article 6(2) and Annex III;
- **2 August 2028** for systems that are high-risk under Article 6(1) and Annex I.

Articles 12, 19 and 26 sit in the part of the Act that these dates govern. The consolidated text published by the Commission marks which provisions the Omnibus changed. It marks no change in Article 12, Article 19 or Article 26(6): the dates moved, the record-keeping duties read as they did.

Two more things from Article 111:

- A high-risk system already on the market before its date falls under the Act only if its design is significantly changed after that date.
- Systems intended for use by public authorities must comply by 2 August 2030 in any case.

The duty to keep logs starts on those dates. Nothing asks for six months of history on the first day. The calendar is still shorter than it looks, because a retention setup can only be tested by running it: the first deletion under a six-month period happens six months after the first record. A team that wants to have seen one full cycle, from writing through deleting to checking what is left, before 2 December 2027 has to be logging by the start of June 2027.

## What the Act does not say

- **It gives no format.** Nothing in these articles says how a log is structured or stored. That is left to standards, which were still drafts when we [last looked at them](https://palimpsests.dev/notes/ai-logging-standards-24970-18229/) in October 2026.
- **It lists events for one kind of system only.** Article 12(3) names what must be logged for remote biometric identification: the period of each use, the reference database, the input data that led to a match, and who verified the result. For every other high-risk system the Act gives the purposes and leaves the list to the provider.
- **It does not say what happens at the end of the period.** Deleting is allowed; how to do it so that the rest of the record can still be trusted is not addressed.

## Keeping less makes the period easier

The two pressures above look like a conflict: keep logs for at least six months, and do not keep personal data longer than needed. Most of the conflict comes from logs that hold content, such as prompts, replies and the data a tool was given.

A log that records what happened without the content is easier on both sides. It can be kept for the whole appropriate period, shown to an authority, and handed to an auditor, because there is little in it to protect. What it loses is the ability to show the content by itself. That is recovered by keeping a fingerprint of the content in the log: whoever still has the content can prove it is the one that was used.

Three properties matter when the period ends:

- **Deletion is declared.** When old records are removed, the log says that a part was removed and what came before it. A reader can tell a planned deletion from a hole.
- **The rest still verifies.** Removing the oldest part does not break the check of what remains.
- **The period is written down.** The log itself states how long it is meant to be kept, so the answer does not depend on someone's memory.

## How Palimpsests does this

[Palimpsests](https://palimpsests.dev/) is an open-source audit log for AI agents and local models. On retention it does four things:

- it cuts its log into parts by size or age, and each new part opens with a record of what came before, so old parts can be deleted and the rest still verifies;
- it lets the operator state a retention period, which is written into the log;
- it records fingerprints of tool arguments and results, not the content, and from version 0.16 makes them with a key that stays with the operator;
- it lets the operator destroy that key for an old part, and writes into the log that the key was destroyed.

The steps are in two runbook pages: [keep a log for six months without filling the disk](https://palimpsests.dev/runbook/rotate-a-hash-chained-log/) and [erase what an AI log can prove](https://palimpsests.dev/runbook/erase-data-from-an-ai-audit-log/).

It is a logging tool, not a compliance product. Choosing the appropriate period, settling who holds the logs, and every other obligation for high-risk systems remain with the provider and the deployer.

## The text, to read yourself

The Commission's AI Act Service Desk publishes the consolidated text with the 2026 amendments marked:

- [Article 12: Record-keeping](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-12)
- [Article 18: Documentation keeping](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-18)
- [Article 19: Automatically generated logs](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-19)
- [Article 21: Cooperation with competent authorities](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-21)
- [Article 26: Obligations of deployers](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-26)
- [Article 111: Systems already on the market](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-111)
- [Article 113: Entry into force and application](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-113)

What the Act asks of a log, set beside what a Palimpsests log records, is on one page: [EU AI Act Article 12](https://palimpsests.dev/eu-ai-act-article-12/).
