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

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.AdvisoryReference;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link CveReadinessChecker}.
 *
 * @version $Id$
 */
@ComponentTest
class CveReadinessCheckerTest
{
    @InjectMockComponents
    private CveReadinessChecker checker;

    @MockComponent
    private PackageRepositoryFinder packageRepositoryFinder;

    @BeforeEach
    void setUp()
    {
        when(this.packageRepositoryFinder.isSupported(any())).thenReturn(true);
        when(this.packageRepositoryFinder.find(any()))
            .thenReturn(Optional.of("https://nexus.xwiki.org/nexus/content/groups/public"));
    }

    private static List<String> keys(List<CveReadinessProblem> problems)
    {
        return problems.stream().map(CveReadinessProblem::key).toList();
    }

    @Test
    void checkCompleteAdvisory()
    {
        assertEquals(List.of(), this.checker.check(CveTestAdvisories.completeAdvisory()));
    }

    @Test
    void checkEmptyAdvisory()
    {
        SecurityAdvisory advisory =
            new SecurityAdvisory(CveTestAdvisories.REFERENCE).setState(SecurityAdvisory.State.DRAFT);

        assertEquals(List.of("notCompleted", "missingCveId", "missingCveDescription", "missingPatch", "missingIssue",
            "missingSourceRepository", "missingCvss", "missingWeakness", "missingImpactedPackage"),
            keys(this.checker.check(advisory)));
    }

    @Test
    void checkInvalidValues()
    {
        SecurityAdvisory advisory = CveTestAdvisories.completeAdvisory()
            .setCveId("CVE-26-1")
            .setSeverity("CVSS:2.0/AV:N")
            .setReferences(List.of(new AdvisoryReference(AdvisoryReference.Kind.CUSTOM, "https://example.org", null),
                new AdvisoryReference(AdvisoryReference.Kind.PATCH, " ", null)));

        assertEquals(List.of(new CveReadinessProblem("invalidCveId", List.of("CVE-26-1")),
            new CveReadinessProblem("missingPatch", List.of()), new CveReadinessProblem("missingIssue", List.of()),
            new CveReadinessProblem("invalidCvss", List.of("CVSS:2.0/AV:N"))), this.checker.check(advisory));
    }

    @Test
    void checkPackages()
    {
        ImpactedPackage incompletePackage = new ImpactedPackage("maven", "org.xwiki.platform:xwiki-platform-foo",
            List.of("[5.1-milestone-1,)"), List.of("17.10.9", "18.4.0"), List.of(), Optional.empty());
        ImpactedPackage npmPackage =
            new ImpactedPackage("npm", "foo", List.of("[1.0,2.0)"), List.of("2.0"), List.of(), Optional.empty());
        when(this.packageRepositoryFinder.isSupported(npmPackage)).thenReturn(false);
        when(this.packageRepositoryFinder.find(incompletePackage)).thenReturn(Optional.empty());
        SecurityAdvisory advisory =
            CveTestAdvisories.completeAdvisory().setVulnerablePackages(List.of(incompletePackage, npmPackage));

        assertEquals(List.of(new CveReadinessProblem("incompleteVersionRange",
                List.of("org.xwiki.platform:xwiki-platform-foo", "[5.1-milestone-1,)", "17.10.9, 18.4.0")),
            new CveReadinessProblem("missingPackageRepository", List.of("org.xwiki.platform:xwiki-platform-foo")),
            new CveReadinessProblem("unsupportedPackage", List.of("foo", "npm"))), this.checker.check(advisory));
    }

    @Test
    void isChecked()
    {
        SecurityAdvisory advisory = new SecurityAdvisory(CveTestAdvisories.REFERENCE);
        for (SecurityAdvisory.State state : SecurityAdvisory.State.values()) {
            advisory.setState(state);
            boolean expected = state != SecurityAdvisory.State.DRAFT && state != SecurityAdvisory.State.DISCARDED;
            if (expected) {
                assertTrue(this.checker.isChecked(advisory), state.name());
            } else {
                assertFalse(this.checker.isChecked(advisory), state.name());
            }
        }
    }
}
