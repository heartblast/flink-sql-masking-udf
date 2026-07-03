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
class MaskSensitiveFunctionTest {

    private final MaskSensitiveFunction fn = new MaskSensitiveFunction();

    @Test
    @DisplayName("masks an RRN inside a sentence")
    void rrnSentence() {
        assertEquals("고객 주민번호는 ******-******* 입니다.",
                fn.eval("고객 주민번호는 900101-1234567 입니다."));
    }

    @Test
    @DisplayName("masks multiple types in one JSON payload")
    void jsonPayload() {
        String in = "{\"rrn\":\"900101-1234567\",\"card\":\"1234-5678-9012-3456\","
                + "\"mobile\":\"010-1234-5678\",\"email\":\"hong@example.com\","
                + "\"ip\":\"192.168.10.123\"}";
        String expected = "{\"rrn\":\"******-*******\",\"card\":\"1234-****-****-3456\","
                + "\"mobile\":\"010-****-5678\",\"email\":\"ho****@example.com\","
                + "\"ip\":\"192.168.10.xxx\"}";
        assertEquals(expected, fn.eval(in));
    }

    @Test
    @DisplayName("masks multiple types in a URL query string")
    void queryString() {
        String in = "uri=/login?rrn=900101-1234567&card=1234-5678-9012-3456&ip=192.168.10.123";
        String expected = "uri=/login?rrn=******-*******&card=1234-****-****-3456&ip=192.168.10.xxx";
        assertEquals(expected, fn.eval(in));
    }

    @Test
    @DisplayName("masks mobile and email together")
    void mobileAndEmail() {
        assertEquals("user ho****@example.com called 010-****-5678",
                fn.eval("user hong@example.com called 010-1234-5678"));
    }

    @Test
    @DisplayName("keeps text with no sensitive data")
    void noPattern() {
        assertEquals("just a normal log line", fn.eval("just a normal log line"));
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
