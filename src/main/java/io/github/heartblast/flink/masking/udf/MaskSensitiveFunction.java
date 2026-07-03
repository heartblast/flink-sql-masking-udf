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

import io.github.heartblast.flink.masking.SensitiveMasker;
import org.apache.flink.table.functions.ScalarFunction;

/**
 * Flink SQL UDF {@code mask_sensitive}: masks every supported sensitive type in a
 * single free-text field (log line, JSON body, URL query string, ...).
 *
 * <p>Types are applied in the order RRN &rarr; card &rarr; mobile &rarr; email
 * &rarr; account &rarr; IPv4. RRN and card (the longest digit runs) are handled
 * first so their masked digits can no longer be misread by the shorter numeric
 * patterns. Individual rules are reused from {@code SensitiveMasker}; nothing is
 * duplicated.
 *
 * <pre>{@code
 * CREATE TEMPORARY SYSTEM FUNCTION mask_sensitive
 *   AS 'io.github.heartblast.flink.masking.udf.MaskSensitiveFunction' LANGUAGE JAVA;
 * }</pre>
 *
 * Stateless and thread-safe.
 */
public class MaskSensitiveFunction extends ScalarFunction {

    public String eval(String input) {
        return SensitiveMasker.maskAll(input);
    }
}
