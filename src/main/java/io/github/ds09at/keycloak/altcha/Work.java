// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/** The proof of work one challenge asks for: algorithm, cost per attempt and the attempt range. */
record Work(Algorithm algorithm, int cost, int memoryCost, int parallelism, int counterMin, int counterMax) {

    /**
     * Reads the work settings for {@code algorithm}. If the values do not fit together, all of them
     * fall back to the algorithm's defaults, so a partial mistake cannot produce an odd combination.
     */
    static Work read(Algorithm algorithm, Map<String, String> config, Consumer<String> invalid) {
        Algorithm.Profile profile = algorithm.profile();
        Work work = new Work(algorithm,
                profile.cost().read(Settings.COST, config, invalid),
                profile.memoryCost().read(Settings.MEMORY_COST, algorithm.memoryHard() ? config : Map.of(), invalid),
                profile.parallelism().read(Settings.PARALLELISM, algorithm.memoryHard() ? config : Map.of(), invalid),
                profile.counterMin().read(Settings.COUNTER_MIN, config, invalid),
                profile.counterMax().read(Settings.COUNTER_MAX, config, invalid));
        List<String> conflicts = work.conflicts();
        conflicts.forEach(invalid);
        return conflicts.isEmpty() ? work : profile.defaults(algorithm);
    }

    /** Expected work of the slowest challenge, in the unit of the profile's work limit. */
    long total() {
        return (counterMax + 1L) * cost * Math.max(1, memoryCost);
    }

    private List<String> conflicts() {
        List<String> conflicts = new ArrayList<>(3);
        if (counterMin > counterMax) {
            conflicts.add(Settings.COUNTER_MAX);
        }
        // Argon2 rounds the memory down to a multiple of 4 x lanes (RFC 9106, section 3.2); an exact
        // multiple makes the configured memory the memory every attempt really uses.
        if (algorithm.memoryHard() && memoryCost % (4 * parallelism) != 0) {
            conflicts.add(Settings.MEMORY_COST);
        }
        if (total() > algorithm.profile().workLimit()) {
            conflicts.add(Settings.COST);
        }
        return conflicts;
    }
}
