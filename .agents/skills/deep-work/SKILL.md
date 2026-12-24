---
name: deep-work
description: On-demand, gated deeper-work method for non-trivial work (architecture/PR dev plans, audits, RCAs, specs, complex features) or when explicitly asked to work "deep" / "use deep-work". Not for quick lookups, one-line fixes, or routine merges.
---

# Deep Work

## Trigger (on-demand / gated)

Apply on non-trivial work (architecture/PR dev plans, audits, RCAs, specs, complex features) or when explicitly invoked ("deep" / "use deep-work"). Skip on quick lookups, one-line fixes, and routine merges.

## Step 1 — Restate from user's perspective

Restate the goal and problem in your own words (2–3 lines) from the user's perspective before starting heavy work.

## Step 2 — Deeper, not bigger (pre-execution brief rewrite)

Before executing, answer all 4 questions, rewrite the brief to include them, and run that upgraded version without adding scope creep:

1. What would a top professional in this field do or ask here that wasn't asked for?
2. What is the rawest primary source material to start from instead of digested summaries?
3. What concrete methods, tools, or checks should be used?
4. What independent verification (other than the agent or user) proves the result is right?

## Step 3 — Decompose, fresh-eyes critique, second pass

Break the task into subproblems and solve each. Then run a fresh-eyes critique pass (a separate subagent or review pass inside the coding CLI, never Grok Bot tokens) looking for naivete, lack of depth, missing situational context, wishful thinking, under-thinking, and over-thinking. Treat those critiques as a new layer of problems to solve, revise, and return the upgraded result.

## Repo-specific notes

- Step 2's independent proof includes unit/E2E tests and CSP checks.
