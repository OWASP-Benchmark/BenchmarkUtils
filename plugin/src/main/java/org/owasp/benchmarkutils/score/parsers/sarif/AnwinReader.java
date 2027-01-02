/**
 * OWASP Benchmark Project
 *
 * <p>This file is part of the Open Web Application Security Project (OWASP) Benchmark Project For
 * details, please see <a
 * href="https://owasp.org/www-project-benchmark/">https://owasp.org/www-project-benchmark/</a>.
 *
 * <p>The OWASP Benchmark is free software: you can redistribute it and/or modify it under the terms
 * of the GNU General Public License as published by the Free Software Foundation, version 2.
 *
 * <p>The OWASP Benchmark is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
 * PURPOSE. See the GNU General Public License for more details.
 *
 * @author Anwin Labs
 * @created 2026
 */
package org.owasp.benchmarkutils.score.parsers.sarif;

import org.json.JSONArray;
import org.json.JSONObject;
import org.owasp.benchmarkutils.score.ResultFile;
import org.owasp.benchmarkutils.score.TestSuiteResults;

public class AnwinReader extends SarifReader {

    public AnwinReader() {
        super("Anwin", true, CweSourceType.TAG);
    }

    @Override
    public TestSuiteResults parse(ResultFile resultFile) throws Exception {
        JSONArray runs = resultFile.json().getJSONArray("runs");
        for (int i = 0; i < runs.length(); i++) {
            removeUncounted(runs.getJSONObject(i).getJSONArray("results"));
        }

        return super.parse(resultFile);
    }

    private static void removeUncounted(JSONArray results) {
        for (int i = results.length() - 1; i >= 0; i--) {
            JSONObject result = results.getJSONObject(i);
            if (isMarkedAsFalsePositive(result) || hasNoCweNumber(result)) {
                results.remove(i);
            }
        }
    }

    private static boolean isMarkedAsFalsePositive(JSONObject result) {
        JSONObject properties = result.optJSONObject("properties");
        return properties != null
                && (properties.optBoolean("likelyFalse", false)
                        || "FALSE_POSITIVE".equals(properties.optString("status")));
    }

    private static boolean hasNoCweNumber(JSONObject result) {
        JSONObject properties = result.optJSONObject("properties");
        return properties == null || !properties.has("cwe");
    }
}
