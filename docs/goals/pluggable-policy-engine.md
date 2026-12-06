# Implement the Signet policy decision boundary

Implement both active slices of [ADR-0010](../decisions/0010-pluggable-pep-pdp-boundary.md). Run standard Rego in the wallet by default and support optional remote AuthZEN 1.0 access evaluations. Use the wallet's verified facts and the owner’s grant as the maximum authority. Keep connector validation, custodied credentials, atomic counters, approval and execution in Signet.

Provide owner-controlled policy installation and wallet/agent labels, bounded execution, and decision provenance. Test a context-dependent rule with an unchanged grant. Verify refusal before provider dispatch, approval re-evaluation, concurrent quota reservations, private discovery, owner authorization, AuthZEN interoperability, portable wallet restore and release binary size. Use a held PDP request to verify local writes can proceed while remote evaluation is pending.

Record the policy and wire contracts, reproduction instructions and acceptance evidence.
