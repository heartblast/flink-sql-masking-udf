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
class MaskEmailFunctionTest {

    private final MaskEmailFunction fn = new MaskEmailFunction();

    @Test
    @DisplayName("keeps first two local chars and the domain")
    void basic() {
        assertEquals("ho****@example.com", fn.eval("hong@example.com"));
    }

    @Test
    @DisplayName("masks a dotted local part")
    void dottedLocal() {
        assertEquals("ho****@test.co.kr", fn.eval("hong.gildong@test.co.kr"));
    }

    @Test
    @DisplayName("keeps a single-character local part safely")
    void singleCharLocal() {
        assertEquals("a****@example.com", fn.eval("a@example.com"));
    }

    @Test
    @DisplayName("masks email embedded in a key=value string")
    void embedded() {
        assertEquals("email=ho****@example.com", fn.eval("email=hong@example.com"));
    }

    @Test
    @DisplayName("masks email inside a URL query string, stopping at '&'")
    void queryString() {
        assertEquals("?email=ho****@example.com&x=1", fn.eval("?email=hong@example.com&x=1"));
    }

    @Test
    @DisplayName("masks email inside a JSON string")
    void json() {
        assertEquals("{\"email\":\"ho****@example.com\"}", fn.eval("{\"email\":\"hong@example.com\"}"));
    }

    @Test
    @DisplayName("keeps text without an email")
    void noPattern() {
        assertEquals("no address here", fn.eval("no address here"));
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
