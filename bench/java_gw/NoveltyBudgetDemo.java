/**
 * Reference implementation of the safe-zone novelty budget from
 * Section 3.5 of the paper ("Dialect-Agnostic and Free-Form SQL
 * Injection Defense Using Fingerprinting and Bloom Filters").
 *
 * The production code lives in the companion api-gateway repository at
 *   src/main/java/.../GrafanaSqlHashValidator.java
 * This file extracts the budget logic into a self-contained demo so the
 * algorithm can be reviewed, compiled, and executed without the full
 * Spring Cloud Gateway stack.
 *
 * Formula: B_z = R_z * W_z
 *   R_z = max auto-record rate (new fingerprints per window)
 *   W_z = observation window length
 *
 * Once a safe zone has promoted B_z novel fingerprints inside the
 * current window, any further Bloom misses for that zone are forwarded
 * to the analyst queue instead of being auto-recorded, regardless of
 * their maliciousness score. The window resets automatically on the
 * first event that arrives after it has expired.
 *
 * Usage: javac NoveltyBudgetDemo.java && java NoveltyBudgetDemo
 */

import java.util.concurrent.ConcurrentHashMap;

public class NoveltyBudgetDemo {

    static final int MAX_RATE_PER_WINDOW = 3;
    static final long WINDOW_MILLIS = 5_000L;

    private final ConcurrentHashMap<String, long[]> noveltyCounters = new ConcurrentHashMap<>();

    /**
     * Returns true when the novelty budget for the given route has been
     * exhausted in the current window. Each route is tracked as a pair
     * [count, windowStartMillis]. If the window has elapsed since the
     * stored start, the counter is reset before the comparison.
     */
    public boolean isNoveltyBudgetExceeded(String route) {
        long now = System.currentTimeMillis();
        long[] state = noveltyCounters.compute(route, (k, v) -> {
            if (v == null || (now - v[1]) > WINDOW_MILLIS) {
                return new long[]{0L, now};
            }
            return v;
        });
        return state[0] >= MAX_RATE_PER_WINDOW;
    }

    /**
     * Records one auto-promotion for the given route. Must be called
     * only after a successful isNoveltyBudgetExceeded() check returned
     * false and the fingerprint was actually inserted into the allowlist.
     */
    public void incrementNoveltyCounter(String route) {
        noveltyCounters.computeIfPresent(route, (k, v) -> {
            v[0]++;
            return v;
        });
    }

    /**
     * Simulated safe-zone auto-record path. In the real gateway this
     * corresponds to the branch inside GrafanaSqlHashValidator where
     * self-recording is enabled and a Bloom miss is observed.
     */
    public String handleBloomMiss(String route, String fingerprint) {
        if (isNoveltyBudgetExceeded(route)) {
            return "ANALYST_QUEUE (budget exceeded)";
        }
        incrementNoveltyCounter(route);
        return "AUTO_RECORDED";
    }

    public static void main(String[] args) throws Exception {
        NoveltyBudgetDemo demo = new NoveltyBudgetDemo();
        String route = "/api/ds/query";

        System.out.printf("Novelty budget demo: R_z=%d, W_z=%d ms%n",
                MAX_RATE_PER_WINDOW, WINDOW_MILLIS);
        System.out.println("Feeding 5 novel fingerprints in rapid succession...");
        for (int i = 1; i <= 5; i++) {
            String decision = demo.handleBloomMiss(route, "fp-" + i);
            System.out.printf("  fp-%d -> %s%n", i, decision);
        }

        System.out.println("\nSleeping past the window and retrying...");
        Thread.sleep(WINDOW_MILLIS + 100);
        String decision = demo.handleBloomMiss(route, "fp-6");
        System.out.printf("  fp-6 -> %s%n", decision);
    }
}
