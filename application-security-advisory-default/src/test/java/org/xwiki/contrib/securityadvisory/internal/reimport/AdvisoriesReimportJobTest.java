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
package org.xwiki.contrib.securityadvisory.internal.reimport;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.securityadvisory.AdvisoryImporter;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.VersionReleasedManager;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link AdvisoriesReimportJob}.
 *
 * @version $Id$
 */
@ComponentTest
class AdvisoriesReimportJobTest
{
    private static final List<String> SECURITY_SPACE = List.of("SecurityAdvisoryApplication", "SecurityEntries");

    @RegisterExtension
    private final LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    @InjectMockComponents
    private AdvisoriesReimportJob job;

    @MockComponent
    private AdvisoryImporter advisoryImporter;

    @MockComponent
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    @MockComponent
    private VersionReleasedManager versionReleasedManager;

    @Test
    void importAllAdvisoriesAgainDespiteFailures() throws Exception
    {
        SecurityAdvisory failing = advisory("GHSA-aaaa-bbbb-cccc");
        SecurityAdvisory released = advisory("GHSA-dddd-eeee-ffff");
        SecurityAdvisory unchanged = advisory("GHSA-gggg-hhhh-iiii");
        // All the advisories are imported, whatever their last update.
        when(this.advisoryImporter.importAdvisories(null)).thenReturn(List.of(failing, released, unchanged));
        doThrow(new SecurityAdvisoryException("Failed")).when(this.securityAdvisoriesManager).writeAdvisory(failing);
        when(this.versionReleasedManager.updateReleasedVersions(released)).thenReturn(true);

        this.job.runInternal();

        verify(this.securityAdvisoriesManager).writeAdvisoryImpactedPackagesReleaseInformation(released);
        verify(this.securityAdvisoriesManager).writeAdvisory(unchanged);
        verify(this.securityAdvisoriesManager, never()).writeAdvisoryImpactedPackagesReleaseInformation(unchanged);
        assertEquals("Failed to save the advisory [https://github.com/xwiki/xwiki-platform/security/advisories/"
            + "GHSA-aaaa-bbbb-cccc] imported again.", this.logCapture.getMessage(0));
        assertEquals("Imported again [2] advisories out of [3].", this.logCapture.getMessage(1));
    }

    private static SecurityAdvisory advisory(String ghsaId)
    {
        return new SecurityAdvisory(new DocumentReference("xwiki", SECURITY_SPACE, ghsaId))
            .setAdvisoryLink("https://github.com/xwiki/xwiki-platform/security/advisories/" + ghsaId);
    }
}
