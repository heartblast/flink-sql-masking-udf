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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;
import java.util.function.Function;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Differential test: every {@link SensitiveMasker} entry point must produce
 * byte-identical output to {@link ReferenceMasker}, the frozen pre-refactor
 * implementation, over the whole {@link MaskingCorpus}.
 *
 * <p>This is the safety net for the CPU refactor. The existing per-UDF tests pin
 * roughly forty hand-written vectors; this pins tens of thousands of generated
 * ones, which is what catches an off-by-one in an index-arithmetic rewrite --
 * the failure mode that would silently leak plain-text PII.
 *
 * <p>Failure messages include the offending input because these are dummy values
 * generated inside the test; production code never logs its input.
 */
class SensitiveMaskerDifferentialTest {

    private static void compare(String name,
                                Function<String, String> reference,
                                Function<String, String> actual) {
        List<String> corpus = MaskingCorpus.full();
        for (String in : corpus) {
            String expected = reference.apply(in);
            String got = actual.apply(in);
            assertEquals(expected, got,
                    () -> name + " diverged for input=" + MaskingCorpus.escape(in));
        }
    }

    @Test
    @DisplayName("maskRrn matches the frozen reference over the whole corpus")
    void rrn() {
        compare("maskRrn", ReferenceMasker::maskRrn, SensitiveMasker::maskRrn);
    }

    @Test
    @DisplayName("maskMobile matches the frozen reference over the whole corpus")
    void mobile() {
        compare("maskMobile", ReferenceMasker::maskMobile, SensitiveMasker::maskMobile);
    }

    @Test
    @DisplayName("maskEmail matches the frozen reference over the whole corpus")
    void email() {
        compare("maskEmail", ReferenceMasker::maskEmail, SensitiveMasker::maskEmail);
    }

    @Test
    @DisplayName("maskCardNo matches the frozen reference over the whole corpus")
    void cardNo() {
        compare("maskCardNo", ReferenceMasker::maskCardNo, SensitiveMasker::maskCardNo);
    }

    @Test
    @DisplayName("maskAccountNo matches the frozen reference over the whole corpus")
    void accountNo() {
        compare("maskAccountNo", ReferenceMasker::maskAccountNo, SensitiveMasker::maskAccountNo);
    }

    @Test
    @DisplayName("maskIp matches the frozen reference over the whole corpus")
    void ip() {
        compare("maskIp", ReferenceMasker::maskIp, SensitiveMasker::maskIp);
    }

    @Test
    @DisplayName("maskAll matches the frozen reference over the whole corpus")
    void all() {
        compare("maskAll", ReferenceMasker::maskAll, SensitiveMasker::maskAll);
    }

    @Test
    @DisplayName("null and empty contracts are identical to the reference")
    void nullAndEmptyContracts() {
        assertNull(SensitiveMasker.maskAll(null));
        assertNull(SensitiveMasker.maskRrn(null));
        assertNull(SensitiveMasker.maskMobile(null));
        assertNull(SensitiveMasker.maskEmail(null));
        assertNull(SensitiveMasker.maskCardNo(null));
        assertNull(SensitiveMasker.maskAccountNo(null));
        assertNull(SensitiveMasker.maskIp(null));
        assertEquals("", SensitiveMasker.maskAll(""));
        assertEquals("", SensitiveMasker.maskRrn(""));
        assertEquals("", SensitiveMasker.maskMobile(""));
        assertEquals("", SensitiveMasker.maskEmail(""));
        assertEquals("", SensitiveMasker.maskCardNo(""));
        assertEquals("", SensitiveMasker.maskAccountNo(""));
        assertEquals("", SensitiveMasker.maskIp(""));
    }
}
