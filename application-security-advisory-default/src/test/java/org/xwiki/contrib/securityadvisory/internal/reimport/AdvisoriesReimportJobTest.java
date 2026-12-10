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
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.internal.AdvisoryImportSaver;
import org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinkChecker;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
    private static final String ADVISORIES_URL = "https://github.com/xwiki/xwiki-platform/security/advisories/";

    @RegisterExtension
    private final LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    @InjectMockComponents
    private AdvisoriesReimportJob job;

    @MockComponent
    private AdvisoryLinkChecker advisoryLinkChecker;

    @MockComponent
    private AdvisoryImportSaver advisoryImportSaver;

    @Test
    void importAllAdvisoriesAgainDespiteFailures() throws Exception
    {
        String failing = ADVISORIES_URL + "GHSA-aaaa-bbbb-cccc";
        String imported = ADVISORIES_URL + "GHSA-dddd-eeee-ffff";
        when(this.advisoryLinkChecker.getImportedAdvisoryLinks()).thenReturn(List.of(failing, imported));
        when(this.advisoryImportSaver.importAndSave(failing)).thenThrow(new SecurityAdvisoryException("Not found"));
        when(this.advisoryImportSaver.importAndSave(imported)).thenReturn(new DocumentReference("xwiki",
            List.of("SecurityAdvisoryApplication", "SecurityEntries"), "GHSA-dddd-eeee-ffff"));

        this.job.runInternal();

        verify(this.advisoryImportSaver).importAndSave(imported);
        assertEquals("Failed to import the advisory [" + failing + "] again.", this.logCapture.getMessage(0));
        assertEquals("Imported the advisory [" + imported + "] again in "
            + "[xwiki:SecurityAdvisoryApplication.SecurityEntries.GHSA-dddd-eeee-ffff].", this.logCapture.getMessage(1));
        assertEquals("Imported again [1] advisories out of [2].", this.logCapture.getMessage(2));
    }
}
