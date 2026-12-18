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
import org.owasp.benchmarkutils.score.BenchmarkScore;
import org.owasp.benchmarkutils.score.ResultFile;
import org.owasp.benchmarkutils.score.TestCaseResult;
import org.owasp.benchmarkutils.score.TestSuiteResults;
import org.owasp.benchmarkutils.score.parsers.Reader;

public class AnwinReader extends Reader {

    static final String TOOL_NAME = "Anwin";

    @Override
    public boolean canRead(ResultFile resultFile) {
        try {
            return resultFile.isJson()
                    && TOOL_NAME.equals(
                            SarifReader.toolDriver(SarifReader.firstRun(resultFile))
                                    .getString("name"));
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public TestSuiteResults parse(ResultFile resultFile) throws Exception {
        TestSuiteResults testSuiteResults =
                new TestSuiteResults(TOOL_NAME, true, TestSuiteResults.ToolType.SAST);
        testSuiteResults.setTime(resultFile.file());

        JSONObject driver = SarifReader.toolDriver(SarifReader.firstRun(resultFile));
        if (driver.has("version")) {
            testSuiteResults.setToolVersion(driver.getString("version"));
        }

        JSONArray runs = resultFile.json().getJSONArray("runs");
        for (int i = 0; i < runs.length(); i++) {
            JSONArray results = runs.getJSONObject(i).optJSONArray("results");
            if (results == null) {
                continue;
            }
            for (int j = 0; j < results.length(); j++) {
                TestCaseResult tcr = testCaseResultFor(results.getJSONObject(j));
                if (tcr != null) {
                    testSuiteResults.put(tcr);
                }
            }
        }

        return testSuiteResults;
    }

    private TestCaseResult testCaseResultFor(JSONObject result) {
        JSONObject properties = result.optJSONObject("properties");
        if (properties == null || !properties.has("cwe")) {
            return null;
        }
        if (properties.optBoolean("likelyFalse", false)
                || "FALSE_POSITIVE".equals(properties.optString("status"))) {
            return null;
        }

        String uri = resultUri(result);
        if (uri == null) {
            return null;
        }
        String className = extractFilenameWithoutEnding(uri);
        if (!className.startsWith(BenchmarkScore.TESTCASENAME)) {
            return null;
        }

        TestCaseResult tcr = new TestCaseResult();
        tcr.setCWE(properties.getInt("cwe"));
        tcr.setCategory(result.optString("ruleId"));
        tcr.setConfidence(0);
        tcr.setNumber(testNumber(className));
        return tcr;
    }

    private static String resultUri(JSONObject result) {
        JSONArray locations = result.optJSONArray("locations");
        if (locations == null || locations.isEmpty()) {
            return null;
        }
        return locations
                .getJSONObject(0)
                .getJSONObject("physicalLocation")
                .getJSONObject("artifactLocation")
                .getString("uri");
    }
}
