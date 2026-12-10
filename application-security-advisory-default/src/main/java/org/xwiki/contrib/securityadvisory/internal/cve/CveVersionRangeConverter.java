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

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.commons.lang3.StringUtils;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;

/**
 * Convert the Maven version ranges of an impacted package to the version ranges of a CVE record, where a range starts
 * with an inclusive version and ends either before or at a given version.
 *
 * @version $Id$
 * @since 2.3.4
 */
public final class CveVersionRangeConverter
{
    /**
     * Matches one Maven range, e.g. {@code [1.0,2.0)}, {@code (,2.0]} or {@code [1.0]}.
     */
    private static final Pattern RANGE_PATTERN = Pattern.compile("(?<open>[\\[(])\\s*(?<lower>[^,\\])]*)\\s*"
        + "(?<comma>,)?\\s*(?<upper>[^\\])]*)\\s*(?<close>[\\])])");

    /**
     * The lower bound of a range without one: the CVE record format uses {@code 0} for "every version before".
     */
    private static final String NO_LOWER_BOUND = "0";

    /**
     * The upper bound of a range without one: the CVE record format uses {@code *} for "every version after".
     */
    private static final String NO_UPPER_BOUND = "*";

    private static final String INVALID_RANGE = "invalidVersionRange";

    private static final String RANGES_SEPARATOR = ", ";

    private CveVersionRangeConverter()
    {
    }

    /**
     * Convert the ranges of the given package.
     *
     * @param impactedPackage the package to convert the ranges of
     * @param problems where to add the reasons why the ranges cannot be converted
     * @return the converted ranges, meaningful only if no problem was added
     */
    public static List<CveVersionRange> convert(ImpactedPackage impactedPackage, List<CveReadinessProblem> problems)
    {
        List<CveVersionRange> ranges = new ArrayList<>();
        String packageName = impactedPackage.packageName();
        List<String> affectedRanges = impactedPackage.affectedVersionsRanges();
        if (affectedRanges == null || affectedRanges.stream().allMatch(StringUtils::isBlank)) {
            problems.add(new CveReadinessProblem("noVersionRange", List.of(packageName)));
            return ranges;
        }
        List<String> patchedVersions = (impactedPackage.patchedVersions() != null)
            ? impactedPackage.patchedVersions().stream().filter(StringUtils::isNotBlank).toList() : List.of();
        for (String affectedRange : affectedRanges) {
            if (StringUtils.isNotBlank(affectedRange)) {
                convert(affectedRange.trim(), packageName, patchedVersions, ranges, problems);
            }
        }
        return ranges;
    }

    private static void convert(String affectedRange, String packageName, List<String> patchedVersions,
        List<CveVersionRange> ranges, List<CveReadinessProblem> problems)
    {
        if (!StringUtils.containsAny(affectedRange, "[(")) {
            // A version without brackets is a single affected version.
            ranges.add(new CveVersionRange(affectedRange, null, null));
            return;
        }
        Matcher matcher = RANGE_PATTERN.matcher(affectedRange);
        int end = 0;
        while (matcher.find()) {
            if (StringUtils.isNotBlank(StringUtils.strip(affectedRange.substring(end, matcher.start()),
                RANGES_SEPARATOR)))
            {
                break;
            }
            end = matcher.end();
            CveVersionRange range = convert(matcher, affectedRange, packageName, patchedVersions, problems);
            if (range != null) {
                ranges.add(range);
            }
        }
        if (end == 0 || StringUtils.isNotBlank(StringUtils.strip(affectedRange.substring(end), RANGES_SEPARATOR))) {
            problems.add(new CveReadinessProblem(INVALID_RANGE, List.of(packageName, affectedRange)));
        }
    }

    private static CveVersionRange convert(Matcher matcher, String affectedRange, String packageName,
        List<String> patchedVersions, List<CveReadinessProblem> problems)
    {
        String lower = matcher.group("lower").trim();
        boolean lowerInclusive = "[".equals(matcher.group("open"));
        boolean upperInclusive = "]".equals(matcher.group("close"));
        CveVersionRange range = null;
        if (matcher.group("comma") == null) {
            // [a] is the single version a.
            if (lowerInclusive && upperInclusive && !lower.isEmpty()) {
                range = new CveVersionRange(lower, null, null);
            } else {
                problems.add(new CveReadinessProblem(INVALID_RANGE, List.of(packageName, affectedRange)));
            }
        } else if (!lower.isEmpty() && !lowerInclusive) {
            // The CVE record format has no exclusive lower bound.
            problems.add(new CveReadinessProblem("exclusiveLowerBound", List.of(packageName, affectedRange)));
        } else {
            range = convertInterval(lower.isEmpty() ? NO_LOWER_BOUND : lower, matcher.group("upper").trim(),
                upperInclusive, affectedRange, packageName, patchedVersions, problems);
        }
        return range;
    }

    private static CveVersionRange convertInterval(String version, String upper, boolean upperInclusive,
        String affectedRange, String packageName, List<String> patchedVersions, List<CveReadinessProblem> problems)
    {
        CveVersionRange range = null;
        if (!upper.isEmpty()) {
            range = upperInclusive ? new CveVersionRange(version, null, upper)
                : new CveVersionRange(version, upper, null);
        } else if (patchedVersions.size() > 1) {
            // An open-ended range is bounded by the patched version, if there is a single one. With several patched
            // versions, the versions affected on each branch cannot be told apart.
            problems.add(new CveReadinessProblem("incompleteVersionRange",
                List.of(packageName, affectedRange, String.join(RANGES_SEPARATOR, patchedVersions))));
        } else {
            range = new CveVersionRange(version, patchedVersions.isEmpty() ? NO_UPPER_BOUND : patchedVersions.get(0),
                null);
        }
        return range;
    }
}
