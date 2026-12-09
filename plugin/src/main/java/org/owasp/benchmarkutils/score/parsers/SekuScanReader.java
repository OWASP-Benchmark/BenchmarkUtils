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
 * PURPOSE. See the GNU General Public License for more details
 *
 * @author Miroslav Stampar
 * @created 2026
 */
package org.owasp.benchmarkutils.score.parsers;

import java.util.HashMap;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONObject;
import org.owasp.benchmarkutils.score.BenchmarkScore;
import org.owasp.benchmarkutils.score.CweNumber;
import org.owasp.benchmarkutils.score.ResultFile;
import org.owasp.benchmarkutils.score.TestCaseResult;
import org.owasp.benchmarkutils.score.TestSuiteResults;

/**
 * Reader for SekuScan SARIF 2.1.0 results. SekuScan is a DAST tool.
 *
 * <p>Extends {@link Reader} directly, as the other dynamic readers here do, rather than {@link
 * org.owasp.benchmarkutils.score.parsers.sarif.SarifReader}, which is used by the static tools: its
 * results are constructed as {@link TestSuiteResults.ToolType#SAST}, and it takes the test case
 * name straight from the result URI.
 *
 * <p>That second point matters for any dynamic tool. A DAST finding locates itself with the URL it
 * was found on, so the URI carries the parameter that was attacked:
 *
 * <pre>https://127.0.0.1:19350/benchmark/sqli-00/BenchmarkTest00008?foo=bar</pre>
 *
 * <p>{@link #testCaseName(JSONObject)} drops the query and fragment so the last path segment is the
 * test case name.
 *
 * <p>CWE numbers come from the <code>external/cwe/cwe-NNN</code> rule tags SekuScan already writes
 * for GitHub code scanning, so there is no mapping table here to fall behind. A rule with no CWE
 * tag is skipped with a warning rather than guessed at.
 */
public class SekuScanReader extends Reader {

    private static final String TOOL_NAME = "sekuscan";
    private static final String CWE_TAG_PREFIX = "external/cwe/cwe-";

    @Override
    public boolean canRead(ResultFile resultFile) {
        try {
            return resultFile.isJson()
                    && resultFile.json().has("runs")
                    && TOOL_NAME.equalsIgnoreCase(
                            resultFile
                                    .json()
                                    .getJSONArray("runs")
                                    .getJSONObject(0)
                                    .getJSONObject("tool")
                                    .getJSONObject("driver")
                                    .getString("name"));
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public TestSuiteResults parse(ResultFile resultFile) throws Exception {
        TestSuiteResults tr =
                new TestSuiteResults("SekuScan", true, TestSuiteResults.ToolType.DAST);

        JSONArray runs = resultFile.json().getJSONArray("runs");

        for (int i = 0; i < runs.length(); i++) {
            JSONObject run = runs.getJSONObject(i);
            JSONObject driver = run.getJSONObject("tool").getJSONObject("driver");

            if (driver.has("semanticVersion")) {
                tr.setToolVersion(driver.getString("semanticVersion"));
            } else if (driver.has("version")) {
                tr.setToolVersion(driver.getString("version"));
            }

            Map<String, Integer> cweByRule = cweByRule(driver);

            if (!run.has("results")) {
                continue;
            }

            JSONArray results = run.getJSONArray("results");

            for (int j = 0; j < results.length(); j++) {
                TestCaseResult tcr = testCaseResult(results.getJSONObject(j), cweByRule);

                if (tcr != null) {
                    tr.put(tcr);
                }
            }
        }

        // Picks the scan time out of the filename, when it is there
        tr.setTime(resultFile.file());

        return tr;
    }

    /** rule id -&gt; CWE, read from the <code>external/cwe/cwe-NNN</code> tag on each rule. */
    private static Map<String, Integer> cweByRule(JSONObject driver) {
        Map<String, Integer> mappings = new HashMap<>();

        if (!driver.has("rules")) {
            return mappings;
        }

        JSONArray rules = driver.getJSONArray("rules");

        for (int i = 0; i < rules.length(); i++) {
            JSONObject rule = rules.getJSONObject(i);

            if (!rule.has("properties") || !rule.getJSONObject("properties").has("tags")) {
                continue;
            }

            JSONArray tags = rule.getJSONObject("properties").getJSONArray("tags");

            for (int j = 0; j < tags.length(); j++) {
                String tag = tags.getString(j).toLowerCase();

                // Only the first CWE tag on a rule counts, as elsewhere in this project
                if (tag.startsWith(CWE_TAG_PREFIX) && !mappings.containsKey(rule.getString("id"))) {
                    try {
                        mappings.put(
                                rule.getString("id"),
                                Integer.parseInt(tag.substring(CWE_TAG_PREFIX.length())));
                    } catch (NumberFormatException ignored) {
                        // a malformed tag is not a mapping
                    }
                }
            }
        }

        return mappings;
    }

    private static TestCaseResult testCaseResult(
            JSONObject result, Map<String, Integer> cweByRule) {
        String testCase = testCaseName(result);

        if (testCase == null || !testCase.startsWith(BenchmarkScore.TESTCASENAME)) {
            return null;
        }

        String ruleId = result.getString("ruleId");
        int cwe = cweByRule.getOrDefault(ruleId, CweNumber.UNMAPPED);

        if (cwe == CweNumber.UNMAPPED) {
            System.out.println("WARNING: No CWE mapping found for ruleID: " + ruleId);
            return null;
        }

        TestCaseResult tcr = new TestCaseResult();

        tcr.setCWE(cwe);
        tcr.setCategory(ruleId);
        tcr.setEvidence(result.getJSONObject("message").getString("text"));
        tcr.setConfidence(0);
        tcr.setNumber(testNumber(testCase));

        return tcr;
    }

    /**
     * The last path segment of the result URL, with any query string or fragment dropped.
     *
     * <p>A DAST finding points at the request that produced it, so the URI carries the parameter
     * that was attacked: <code>.../BenchmarkTest00023?vector=foo</code>. Keeping the query would
     * leave the test case name unmatched and the finding silently uncounted.
     */
    private static String testCaseName(JSONObject result) {
        String uri;

        try {
            uri =
                    result.getJSONArray("locations")
                            .getJSONObject(0)
                            .getJSONObject("physicalLocation")
                            .getJSONObject("artifactLocation")
                            .getString("uri");
        } catch (Exception e) {
            // A finding with no location cannot be attributed to a test case
            return null;
        }

        int cut = uri.indexOf('?');
        if (cut > -1) {
            uri = uri.substring(0, cut);
        }

        cut = uri.indexOf('#');
        if (cut > -1) {
            uri = uri.substring(0, cut);
        }

        while (uri.endsWith("/")) {
            uri = uri.substring(0, uri.length() - 1);
        }

        return extractFilenameWithoutEnding(uri);
    }
}
