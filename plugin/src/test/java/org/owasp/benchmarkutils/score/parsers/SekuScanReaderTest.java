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
 * @author Miroslav Stampar
 * @created 2026
 */
package org.owasp.benchmarkutils.score.parsers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.benchmarkutils.score.BenchmarkScore;
import org.owasp.benchmarkutils.score.CweNumber;
import org.owasp.benchmarkutils.score.ResultFile;
import org.owasp.benchmarkutils.score.TestHelper;
import org.owasp.benchmarkutils.score.TestSuiteResults;

class SekuScanReaderTest extends ReaderTestBase {

    private ResultFile resultFile;

    @BeforeEach
    void setUp() {
        resultFile = TestHelper.resultFileOf("testfiles/Benchmark_SekuScan-0.2.15.sarif");
        BenchmarkScore.TESTCASENAME = "BenchmarkTest";
    }

    @Test
    void onlySekuScanReaderReportsCanReadAsTrue() {
        assertOnlyMatcherClassIs(this.resultFile, SekuScanReader.class);
    }

    @Test
    void readerHandlesGivenResultFile() throws Exception {
        SekuScanReader reader = new SekuScanReader();
        TestSuiteResults result = reader.parse(resultFile);

        assertEquals(TestSuiteResults.ToolType.DAST, result.getToolType());
        assertEquals("SekuScan", result.getToolName());
        assertEquals("0.2.15", result.getToolVersion());
        assertTrue(result.isCommercial());

        // A sample of a Benchmark 1.2 run: three results from each of the
        // seven categories, not the whole scan.
        assertEquals(21, result.getTotalResults());
    }

    /** One case from each of the seven categories the file reports. */
    @Test
    void everyCategoryMapsToItsBenchmarkCwe() throws Exception {
        SekuScanReader reader = new SekuScanReader();
        TestSuiteResults result = reader.parse(resultFile);

        assertEquals(CweNumber.PATH_TRAVERSAL, result.get(1).get(0).getCWE());
        assertEquals(CweNumber.COMMAND_INJECTION, result.get(6).get(0).getCWE());
        assertEquals(CweNumber.SQL_INJECTION, result.get(8).get(0).getCWE());
        assertEquals(CweNumber.LDAP_INJECTION, result.get(12).get(0).getCWE());
        assertEquals(CweNumber.XSS, result.get(13).get(0).getCWE());
        assertEquals(CweNumber.INSECURE_COOKIE, result.get(87).get(0).getCWE());
        assertEquals(CweNumber.XPATH_INJECTION, result.get(207).get(0).getCWE());
    }

    /**
     * A DAST finding points at the request that produced it, so its URI carries the category
     * directory and the parameter that was attacked:
     *
     * <pre>https://127.0.0.1:19350/benchmark/sqli-00/BenchmarkTest00008?foo=bar</pre>
     *
     * <p>Only the last path segment names the test case. Keeping the query string, or taking an
     * earlier segment, leaves the finding unmatched and silently uncounted - which reads as a miss
     * rather than as a parsing bug, so it is worth a test of its own.
     */
    @Test
    void theTestCaseNameSurvivesTheUrl() throws Exception {
        SekuScanReader reader = new SekuScanReader();
        TestSuiteResults result = reader.parse(resultFile);

        assertEquals(1, result.get(8).size());
        assertEquals(1, result.get(207).size());
    }
}
