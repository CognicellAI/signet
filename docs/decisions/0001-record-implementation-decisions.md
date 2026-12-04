# ADR-0001 · Record Signet implementation decisions in ADRs

**Accepted · 2 December 2026**

## Context

The v2 proposal and delegated-use contract give implementers a common design. As the wallet, signers, and provider adapters are built, maintainers need to recover why a particular implementation choice was made and what evidence supported it.

## Decision

Keep numbered Markdown ADRs in this directory. Use one record per consequential decision about implementation, interoperability, custody, or trust boundaries. Describe the question, the choice, the alternatives considered, and the consequences. Link the relevant proposal or contract section. When the decision depends on a prototype, name the observation that would settle it.

An open choice is **Proposed**. Mark it **Accepted** when agreed. If a later decision replaces it, mark the earlier record **Superseded** and link both records. List each ADR in the [decision log](README.md).

## Consequences

Contributors can trace an implementation choice back to its rationale while continuing to use the [contract](../../delegated-use.md) for wire behavior. Link implementation and verification evidence when it becomes available so readers can distinguish agreement from delivery.
