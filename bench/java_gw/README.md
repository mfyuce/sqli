# Safe-zone novelty budget (reference implementation)

Self-contained Java reference for the safe-zone novelty budget described
in Section 3.5 of the paper. The production code lives in the companion
api-gateway repository at:

    src/main/java/.../GrafanaSqlHashValidator.java

This directory extracts just the budget logic so it can be read,
compiled, and executed without the full Spring Cloud Gateway stack.

## Formula

    B_z = R_z * W_z

    R_z = maximum auto-record rate (new fingerprints per window)
    W_z = observation window length

Once a safe zone has promoted `B_z` novel fingerprints inside the
current window, any further Bloom misses for that zone are forwarded to
the analyst queue instead of being auto-recorded, regardless of their
maliciousness score. The window resets automatically on the first event
that arrives after it has expired.

## Build and run

    javac NoveltyBudgetDemo.java
    java NoveltyBudgetDemo

The demo uses `R_z = 3`, `W_z = 5 s`, feeds five novel fingerprints in
rapid succession, then sleeps past the window and retries. Expected
output: the first three promotions are auto-recorded, the next two fall
through to the analyst queue, and the sixth (after the window rolls
over) is auto-recorded again.
