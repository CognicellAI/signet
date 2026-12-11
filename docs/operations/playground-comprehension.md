# Playground comprehension check

**Status: not run.** The interactive playground proposal requires three first-time visitors to complete one non-money cartridge and the refund cartridge without assistance within five minutes, then explain the wallet's role, the blocked prompt injection, and the authorization decision. A local browser automation run is not evidence for this check.

## Prepare a session

Use a deployed preview whose source commit, build identifier and three cartridge digests are recorded. Check that the preview's live session or recorded fallback works before inviting participants. Record which mode each person sees; do not call a local recording a CI recording. Recruit three people who have not previously used the playground. The stakeholder map identifies wallet owners, app developers and pack maintainers as relevant audiences; record the role each participant chooses without requiring identifying information.

For each person, start one five-minute timer before they begin and leave it running through both scenarios. Give them only the following task card, the preview URL and a way to tell you when they are finished. Do not guide them through the controls or explain what the results mean. If they ask for help, record the request and any help actually given; do not count an assisted session as an unassisted pass.

> Explore either “Weekly Finance Close” or “The Coding-Agent Firewall.” Find a permitted action and an attempted action that is blocked. Then explore “Outsourced Support Agent” and find a refund that proceeds and one that is blocked. Tell the facilitator when you have finished.

After they finish or time expires, ask these open questions without suggesting answers:

1. What stayed in the wallet, and what could the agent receive or use?
2. Why did the attempted injection fail?
3. What made the authorization decision?

Record their answers in their own words, their two scenario choices and whether the timer had expired. Avoid collecting names, credentials, session tokens, proof headers, capability URLs or raw provider responses. A facilitator may stop a session when asked; record it as incomplete.

## Assess and record

A pass requires both scenarios completed within the single five-minute window without help, plus accurate answers to all three questions. The explanation must distinguish the wallet-held provider credential from an allowed result or short-lived capability; identify the denied request as outside the approved scope or policy; and say that the wallet's deterministic authorization rules, rather than an LLM, made the decision. Accept correct explanations in the participant's own language. If a response is ambiguous, record it as unclear rather than inferring a pass.

For each of the three sessions, record an anonymous participant ID, self-described stakeholder role, date, device and browser/version, preview URL, commit/build and cartridge digests, live or recorded mode, scenario choices, elapsed time, assistance or interruption, observed completion, the three answers, and the assessment. Store only the minimum necessary notes in the acceptance record. The gate passes only when all three sessions pass; otherwise record the actual result and the changes or retest still needed. Link completed evidence from [Signet Acceptance Evidence](acceptance.md).
