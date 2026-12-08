# Alert review rubric v2

Judge only the weakness claimed by the alert.

## True positive

Use `true_positive` only when the supplied evidence establishes all material
conditions of the reported weakness. A dangerous API or suspicious expression
is insufficient by itself.

For a bounds alert, the packet must establish both the accessed length/range and
the relevant source or destination capacity. For an arithmetic alert, it must
establish operand types/ranges that permit overflow. For a lifetime alert, an
address escaping its lifetime is enough when a caller-owned object retains it;
actual exploitation need not be shown.

## False positive

Use `false_positive` when the claimed condition is contradicted by explicit
checks, exact object sizes, constant-safe arithmetic, complete initialization,
or a different root cause. A real vulnerability of another CWE does not make
the reported CWE true.

## Uncertain

Use `uncertain` whenever a decision depends on an unavailable macro expansion,
type definition, caller contract, buffer capacity, helper-function contract, or
missing diagnostic location. Do not assume a conventional value for a missing
macro or project invariant.

Partial parsing is not itself a label, but a missing diagnostic site caused by
partial parsing normally requires `uncertain` unless the alleged path can be
reconstructed completely from the packet.

## Evidence rule

Every decisive label must quote the lines that establish or refute every
material condition. If that cannot be done, use `uncertain`.
