/*
 * Copyright 2026 Seokbong Ha
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.github.heartblast.flink.masking;

import com.sun.management.ThreadMXBean;
import java.lang.management.ManagementFactory;
import java.util.function.Function;

/**
 * Plain {@code main()} micro-benchmark for the masking hot path. It is deliberately not a
 * JUnit test: Surefire's default includes are {@code Test*}, {@code *Test}, {@code *Tests}
 * and {@code *TestCase}, so this class is skipped by {@code mvn clean verify} without any
 * pom change, and it cannot be switched on by accident the way a {@code @Disabled @Test}
 * can. It adds no dependency -- {@code HexFormat} and {@code com.sun.management.ThreadMXBean}
 * ship with the JDK.
 *
 * <pre>{@code
 * mvn -q -B test-compile
 * java -XX:+UseSerialGC -Xms1g -Xmx1g -cp "target/classes;target/test-classes" \
 *      io.github.heartblast.flink.masking.MaskingBenchmark new
 * java ... io.github.heartblast.flink.masking.MaskingBenchmark ref
 * }</pre>
 *
 * <p><b>Read the numbers with these limits in mind.</b>
 * <ol>
 *   <li>There is no JMH and therefore no fork isolation. Running {@code ref} and
 *       {@code new} in one JVM pollutes the profile of whichever runs second, so run each
 *       in its own JVM and re-run with the order reversed to confirm.</li>
 *   <li>Run-to-run spread of ±7% is normal here. <b>Treat anything under 15% as noise</b>
 *       and do not report it as an improvement.</li>
 *   <li>Single-threaded. It says nothing about multi-subtask contention, GC pressure at
 *       cluster scale, or cache interference -- which is exactly where the allocation
 *       reductions pay off.</li>
 *   <li>Absolute rows/s here is not a pipeline throughput claim. Only ratios are useful.</li>
 *   <li>The corpus is invented, not sampled. Re-run against masked production log samples
 *       before making any capacity decision.</li>
 * </ol>
 *
 * <p>All rows are dummy data.
 */
public final class MaskingBenchmark {

    private MaskingBenchmark() {
    }

    /**
     * Iteration counts are calibrated per row rather than fixed: the cost of a single row
     * spans five orders of magnitude here (tens of nanoseconds for a gated clean line,
     * milliseconds for the pre-refactor quadratic email scan on a wide JWT row), so any
     * fixed count either takes hours on the slow rows or measures noise on the fast ones.
     */
    private static final long WARMUP_NANOS = 300_000_000L;
    private static final long MEASURE_NANOS = 250_000_000L;
    private static final int MIN_ITERS = 20;
    private static final int MAX_ITERS = 2_000_000;
    private static final int BEST_OF = 5;

    /** Guards against dead-code elimination of the masker calls. */
    private static long sink;

    private record Row(String name, String value) {
    }

    private static final Row[] ROWS = {
        new Row("plain-22B", "just a normal log line"),
        new Row("access-83B",
                "GET /api/v1/orders?page=3 200 12ms ua=curl/8.4.0 rid=b7f1c9 shard=7 host=svc-a"),
        new Row("logback-ts",
                "2026-08-18 11:42:07.913 INFO  c.e.OrderService - order accepted id=88213"),
        new Row("ecs-json-222B",
                "{\"@timestamp\":\"2026-08-18T10:22:41.123Z\",\"log.level\":\"INFO\","
                        + "\"trace.id\":\"4bf92f3577b34da6a3ce929d0e0e4736\","
                        + "\"span.id\":\"00f067aa0ba902b7\",\"service.name\":\"order-svc\","
                        + "\"message\":\"order accepted\"}"),
        new Row("jwt-779B",
                "{\"@timestamp\":\"2026-08-18T10:22:41.123Z\",\"authorization\":\"Bearer "
                        + "eyJhbGciOiJIUzI1NiJ9." + "AbCdEf0123456789".repeat(40)
                        + ".c2lnbmF0dXJl\",\"path\":\"/v1/me\"}"),
        new Row("all-pii-127B",
                "{\"rrn\":\"900101-1234567\",\"card\":\"1234-5678-9012-3456\","
                        + "\"mobile\":\"010-1234-5678\",\"email\":\"hong@example.com\","
                        + "\"ip\":\"192.168.10.123\"}"),
        new Row("korean-pii",
                "고객 주민번호는 900101-1234567 이고 연락처는 010-1234-5678 입니다."),
    };

    public static void main(String[] args) {
        String impl = args.length > 0 ? args[0] : "new";
        Function<String, String> maskAll;
        Function<String, String> maskEmail;
        if ("ref".equalsIgnoreCase(impl)) {
            maskAll = ReferenceMasker::maskAll;
            maskEmail = ReferenceMasker::maskEmail;
        } else if ("new".equalsIgnoreCase(impl)) {
            maskAll = SensitiveMasker::maskAll;
            maskEmail = SensitiveMasker::maskEmail;
        } else {
            System.err.println("usage: MaskingBenchmark [new|ref]");
            return;
        }

        System.out.println("impl=" + impl + "  warmup=" + (WARMUP_NANOS / 1_000_000) + "ms"
                + "  measure=" + (MEASURE_NANOS / 1_000_000) + "ms/round  best-of=" + BEST_OF);
        System.out.println("NOTE: no JMH fork isolation; differences under 15% are noise.");
        System.out.printf("%-16s %-12s %12s %12s %10s%n", "row", "fn", "ns/row", "B/row", "iters");
        for (Row row : ROWS) {
            measure(row, "maskAll", maskAll);
        }
        for (Row row : ROWS) {
            measure(row, "maskEmail", maskEmail);
        }
        System.out.println("sink=" + sink);
    }

    private static void measure(Row row, String fnName, Function<String, String> fn) {
        String value = row.value();

        // Warm up on a wall-clock budget, then size the measured rounds from the observed
        // per-row cost so every row gets a comparable amount of measurement time.
        long warmStart = System.nanoTime();
        long warmIters = 0;
        while (System.nanoTime() - warmStart < WARMUP_NANOS) {
            for (int i = 0; i < 64; i++) {
                consume(fn.apply(value));
            }
            warmIters += 64;
        }
        long perIterNanos = Math.max(1, (System.nanoTime() - warmStart) / Math.max(1, warmIters));
        int iters = (int) Math.max(MIN_ITERS, Math.min(MAX_ITERS, MEASURE_NANOS / perIterNanos));

        ThreadMXBean bean = (ThreadMXBean) ManagementFactory.getThreadMXBean();
        // getId() rather than threadId(): the project targets Java 17, where threadId()
        // does not exist yet.
        long tid = Thread.currentThread().getId();
        long bestNanos = Long.MAX_VALUE;
        long bestBytes = Long.MAX_VALUE;
        for (int round = 0; round < BEST_OF; round++) {
            long bytesBefore = bean.getThreadAllocatedBytes(tid);
            long t0 = System.nanoTime();
            for (int i = 0; i < iters; i++) {
                consume(fn.apply(value));
            }
            long nanos = System.nanoTime() - t0;
            long bytes = bean.getThreadAllocatedBytes(tid) - bytesBefore;
            bestNanos = Math.min(bestNanos, nanos);
            bestBytes = Math.min(bestBytes, bytes);
        }
        System.out.printf("%-16s %-12s %12d %12d %10d%n",
                row.name(), fnName, bestNanos / iters, bestBytes / iters, iters);
    }

    private static void consume(String s) {
        sink ^= s.length() ^ s.hashCode();
    }
}
