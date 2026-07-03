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

/** All test data are dummy values only. Account formats vary widely (see README). */
class MaskAccountNoFunctionTest {

    private final MaskAccountNoFunction fn = new MaskAccountNoFunction();

    @Test
    @DisplayName("masks hyphenated account candidate keeping first/last 3 digits")
    void hyphenated() {
        assertEquals("123-******-**-234", fn.eval("123-456789-01-234"));
    }

    @Test
    @DisplayName("masks contiguous account candidate")
    void contiguous() {
        assertEquals("123*******123", fn.eval("1234567890123"));
    }

    @Test
    @DisplayName("masks account embedded in a key=value string")
    void embedded() {
        assertEquals("acct=123*******123", fn.eval("acct=1234567890123"));
    }

    @Test
    @DisplayName("keeps a number shorter than the account candidate range")
    void tooShort() {
        assertEquals("123456789", fn.eval("123456789"));
    }

    @Test
    @DisplayName("keeps text without an account number")
    void noPattern() {
        assertEquals("no account here", fn.eval("no account here"));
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
}
