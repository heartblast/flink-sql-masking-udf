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
package io.github.heartblast.flink.masking.udf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** All test data are dummy values only. */
class MaskRrnFunctionTest {

    private final MaskRrnFunction fn = new MaskRrnFunction();

    @Test
    @DisplayName("masks hyphenated RRN")
    void hyphenated() {
        assertEquals("******-*******", fn.eval("900101-1234567"));
    }

    @Test
    @DisplayName("masks contiguous RRN")
    void contiguous() {
        assertEquals("*************", fn.eval("9001011234567"));
    }

    @Test
    @DisplayName("masks space-separated RRN")
    void spaced() {
        assertEquals("****** *******", fn.eval("900101 1234567"));
    }

    @Test
    @DisplayName("masks RRN embedded in a sentence")
    void embedded() {
        assertEquals("고객 주민번호는 ******-******* 입니다.",
                fn.eval("고객 주민번호는 900101-1234567 입니다."));
    }

    @Test
    @DisplayName("masks RRN inside a JSON string")
    void json() {
        assertEquals("{\"rrn\":\"******-*******\"}", fn.eval("{\"rrn\":\"900101-1234567\"}"));
    }

    @Test
    @DisplayName("keeps text without an RRN")
    void noPattern() {
        assertEquals("no sensitive data here", fn.eval("no sensitive data here"));
    }

    @Test
    @DisplayName("does not mask an implausible date (false-positive guard)")
    void invalidDate() {
        // Month 13 is not a valid RRN date block.
        assertEquals("991301-1234567", fn.eval("991301-1234567"));
    }

    @Test
    @DisplayName("does not fire inside a longer digit run (boundary guard)")
    void longerDigitRun() {
        assertEquals("12345678901234567890", fn.eval("12345678901234567890"));
    }

    @Test
    @DisplayName("null in -> null out")
    void nullInput() {
        assertNull(fn.eval(null));
    }

    @Test
    @DisplayName("empty in -> empty out")
    void emptyInput() {
        assertEquals("", fn.eval(""));
    }

    @Test
    @DisplayName("handles a long string with a single RRN")
    void longString() {
        String prefix = "log ".repeat(500);
        assertEquals(prefix + "******-*******", fn.eval(prefix + "900101-1234567"));
    }
}
