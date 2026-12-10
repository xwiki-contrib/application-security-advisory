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

import org.xwiki.contrib.securityadvisory.AdvisoryReference;
import org.xwiki.contrib.securityadvisory.Credit;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.Weakness;
import org.xwiki.model.reference.DocumentReference;

/**
 * Build the security advisories used by the tests of the CVE record export.
 *
 * @version $Id$
 */
final class CveTestAdvisories
{
    static final DocumentReference REFERENCE =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"),
            "GHSA-xphf-hcp7-63w5");

    static final ImpactedPackage RELEASE_UI = new ImpactedPackage("maven",
        "org.xwiki.platform:xwiki-platform-release-ui",
        List.of("[5.1-milestone-1,17.10.9)", "[18.0.0-rc-1,18.4.0)"), List.of("17.10.9", "18.4.0"), List.of(),
        Optional.empty());

    private CveTestAdvisories()
    {
    }

    /**
     * @return an advisory holding everything its CVE record needs
     */
    static SecurityAdvisory completeAdvisory()
    {
        return new SecurityAdvisory(REFERENCE)
            .setState(SecurityAdvisory.State.ANNOUNCED)
            .setTitle("RCE via ReleaseSheetHeader")
            .setCveId("CVE-2026-144296")
            .setProduct("xwiki-platform")
            .setAdvisoryLink("https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-xphf-hcp7-63w5")
            .setSeverity("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
            .setCveDescription("XWiki Platform is a generic wiki platform. A user with edit right can execute "
                + "arbitrary code.")
            .setSourceRepository("https://github.com/xwiki/xwiki-platform")
            .setWeaknesses(new ArrayList<>(List.of(new Weakness("CWE-94", "Improper Control of Generation of Code"))))
            .setCredits(new ArrayList<>(List.of(new Credit("Clément Christiaens", "finder"))))
            .setReferences(new ArrayList<>(List.of(
                new AdvisoryReference(AdvisoryReference.Kind.PATCH,
                    "https://github.com/xwiki/xwiki-platform/commit/7f06f4fdd9edeb0017758d13f9ff7e47e084a64a", null),
                new AdvisoryReference(AdvisoryReference.Kind.ISSUE, "https://jira.xwiki.org/browse/XWIKI-24227",
                    null))))
            .setVulnerablePackages(new ArrayList<>(List.of(RELEASE_UI)));
    }
}
