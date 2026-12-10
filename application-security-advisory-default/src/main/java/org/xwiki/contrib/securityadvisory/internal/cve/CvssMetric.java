/*
 * See the NOTICE file distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this software; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA
 * 02110-1301 USA, or see the FSF site: http://www.fsf.org.
 */
package org.xwiki.contrib.securityadvisory.internal.cve;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.apache.commons.lang3.StringUtils;
import org.metaeffekt.core.security.cvss.CvssVector;

/**
 * The CVSS metric of a CVE record, computed from a CVSS vector.
 *
 * @param key the name of the CVE record field holding the metric, e.g. {@code cvssV4_0}
 * @param version the CVSS version, e.g. {@code 4.0}
 * @param vector the CVSS vector
 * @param baseScore the base score of the vector
 * @param baseSeverity the severity band of the base score, e.g. {@code HIGH}
 *
 * @version $Id$
 * @since 2.3.4
 */
public record CvssMetric(String key, String version, String vector, double baseScore, String baseSeverity)
{
    private static final String PREFIX = "CVSS:";

    private static final String SEPARATOR = "/";

    private static final List<String> CVSS3_BASE_METRICS = List.of("AV", "AC", "PR", "UI", "S", "C", "I", "A");

    private static final List<String> CVSS4_BASE_METRICS =
        Stream.concat(CVSS3_BASE_METRICS.subList(0, 4).stream(), Stream.of("AT", "VC", "VI", "VA", "SC", "SI", "SA"))
            .toList();

    /**
     * The base metrics a vector must hold, by CVSS version: the parser of the vector ignores a missing metric.
     */
    private static final Map<String, List<String>> BASE_METRICS = Map.of("3.0", CVSS3_BASE_METRICS,
        "3.1", CVSS3_BASE_METRICS,
        "4.0", CVSS4_BASE_METRICS);

    /**
     * @param vector a CVSS vector, e.g. {@code CVSS:4.0/AV:N/...}
     * @return the metric of the vector, or {@link Optional#empty()} if it's not a valid CVSS 3.0, 3.1 or 4.0 vector
     */
    public static Optional<CvssMetric> of(String vector)
    {
        String trimmedVector = StringUtils.trimToEmpty(vector);
        String version = StringUtils.substringBetween(trimmedVector, PREFIX, SEPARATOR);
        if (version == null || !BASE_METRICS.containsKey(version) || !hasBaseMetrics(trimmedVector, version)) {
            return Optional.empty();
        }
        CvssVector parsedVector;
        try {
            parsedVector = CvssVector.parseVector(trimmedVector);
        } catch (RuntimeException e) {
            return Optional.empty();
        }
        if (parsedVector == null) {
            return Optional.empty();
        }
        // The score is written with one decimal, as CVSS scores are.
        double score = BigDecimal.valueOf(parsedVector.getBaseScore()).setScale(1, RoundingMode.HALF_UP).doubleValue();
        return Optional.of(new CvssMetric("cvssV" + version.replace('.', '_'), version, trimmedVector, score,
            getSeverity(score)));
    }

    private static boolean hasBaseMetrics(String vector, String version)
    {
        String[] parts = StringUtils.split(vector, SEPARATOR);
        List<String> metrics = Arrays.asList(parts).subList(1, parts.length);
        if (metrics.stream().anyMatch(metric -> !metric.matches("[A-Za-z]+:[A-Za-z]+"))) {
            return false;
        }
        Set<String> names =
            metrics.stream().map(metric -> StringUtils.substringBefore(metric, ":")).collect(Collectors.toSet());
        return names.containsAll(BASE_METRICS.get(version));
    }

    private static String getSeverity(double score)
    {
        String severity;
        if (score == 0) {
            severity = "NONE";
        } else if (score < 4) {
            severity = "LOW";
        } else if (score < 7) {
            severity = "MEDIUM";
        } else if (score < 9) {
            severity = "HIGH";
        } else {
            severity = "CRITICAL";
        }
        return severity;
    }
}
