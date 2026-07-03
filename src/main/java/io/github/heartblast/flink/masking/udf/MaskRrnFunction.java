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
 * Flink SQL UDF {@code mask_rrn}: fully masks Korean resident / foreigner
 * registration numbers found in the input, preserving any '-' or space separators.
 *
 * <pre>{@code
 * CREATE TEMPORARY SYSTEM FUNCTION mask_rrn
 *   AS 'io.github.heartblast.flink.masking.udf.MaskRrnFunction' LANGUAGE JAVA;
 * }</pre>
 *
 * Stateless and thread-safe.
 */
public class MaskRrnFunction extends ScalarFunction {

    public String eval(String input) {
        return SensitiveMasker.maskRrn(input);
    }
}
