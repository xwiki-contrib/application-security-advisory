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
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link CveVersionRangeConverter}.
 *
 * @version $Id$
 */
class CveVersionRangeConverterTest
{
    private static final String PACKAGE = "org.xwiki.platform:xwiki-platform-release-ui";

    private final List<CveReadinessProblem> problems = new ArrayList<>();

    private List<CveVersionRange> convert(List<String> ranges, List<String> patchedVersions)
    {
        return CveVersionRangeConverter.convert(
            new ImpactedPackage("maven", PACKAGE, ranges, patchedVersions, List.of(), Optional.empty()),
            this.problems);
    }

    @Test
    void convertBoundedRanges()
    {
        assertEquals(List.of(new CveVersionRange("5.1-milestone-1", "17.10.9", null),
            new CveVersionRange("18.0.0-rc-1", null, "18.3.0")),
            convert(List.of("[5.1-milestone-1,17.10.9)", "[18.0.0-rc-1, 18.3.0]"), List.of("17.10.9", "18.4.0")));
        assertTrue(this.problems.isEmpty());
    }

    @Test
    void convertSeveralRangesInOneValue()
    {
        assertEquals(List.of(new CveVersionRange("1.0", "1.5", null), new CveVersionRange("2.0", "2.3", null)),
            convert(List.of("[1.0,1.5),[2.0,2.3)"), List.of("1.5", "2.3")));
        assertTrue(this.problems.isEmpty());
    }

    @Test
    void convertRangeWithoutLowerBound()
    {
        assertEquals(List.of(new CveVersionRange("0", "2.0", null)), convert(List.of("(,2.0)"), List.of("2.0")));
        assertTrue(this.problems.isEmpty());
    }

    @Test
    void convertSingleVersions()
    {
        assertEquals(List.of(new CveVersionRange("1.0", null, null), new CveVersionRange("1.1", null, null)),
            convert(List.of("[1.0]", "1.1"), List.of("1.2")));
        assertTrue(this.problems.isEmpty());
    }

    @Test
    void convertOpenRangeBoundedByItsSinglePatchedVersion()
    {
        assertEquals(List.of(new CveVersionRange("5.1-milestone-1", "17.10.9", null)),
            convert(List.of("[5.1-milestone-1,)"), List.of("17.10.9")));
        assertEquals(List.of(new CveVersionRange("5.1-milestone-1", "*", null)),
            convert(List.of("[5.1-milestone-1,)"), List.of()));
        assertTrue(this.problems.isEmpty());
    }

    @Test
    void reportIncompleteVersionRange()
    {
        convert(List.of("[5.1-milestone-1,)"), List.of("17.10.9", "18.4.0"));

        assertEquals(List.of(new CveReadinessProblem("incompleteVersionRange",
            List.of(PACKAGE, "[5.1-milestone-1,)", "17.10.9, 18.4.0"))), this.problems);
    }

    @Test
    void reportExclusiveLowerBound()
    {
        convert(List.of("(1.0,2.0)"), List.of("2.0"));

        assertEquals(List.of(new CveReadinessProblem("exclusiveLowerBound", List.of(PACKAGE, "(1.0,2.0)"))),
            this.problems);
    }

    @Test
    void reportInvalidRanges()
    {
        convert(List.of("[1.0,2.0", "(1.0)", "[1.0,2.0) foo"), List.of("2.0"));

        assertEquals(List.of(new CveReadinessProblem("invalidVersionRange", List.of(PACKAGE, "[1.0,2.0")),
            new CveReadinessProblem("invalidVersionRange", List.of(PACKAGE, "(1.0)")),
            new CveReadinessProblem("invalidVersionRange", List.of(PACKAGE, "[1.0,2.0) foo"))), this.problems);
    }

    @Test
    void reportMissingVersionRange()
    {
        convert(List.of(" "), List.of("2.0"));

        assertEquals(List.of(new CveReadinessProblem("noVersionRange", List.of(PACKAGE))), this.problems);
    }
}
