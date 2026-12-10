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
package org.xwiki.contrib.securityadvisory.internal;

import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.AdvisoryImporter;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.VersionReleasedManager;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link AdvisoryImportSaver}.
 *
 * @version $Id$
 */
@ComponentTest
class AdvisoryImportSaverTest
{
    private static final String ADVISORY_URL =
        "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-aaaa-bbbb-cccc";

    private static final DocumentReference ADVISORY_REFERENCE =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"), "GHSA-aaaa-bbbb-cccc");

    @InjectMockComponents
    private AdvisoryImportSaver saver;

    @MockComponent
    private AdvisoryImporter advisoryImporter;

    @MockComponent
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    @MockComponent
    private VersionReleasedManager versionReleasedManager;

    private final SecurityAdvisory advisory = new SecurityAdvisory(ADVISORY_REFERENCE);

    @BeforeEach
    void setUp() throws Exception
    {
        when(this.advisoryImporter.importAdvisory(ADVISORY_URL)).thenReturn(this.advisory);
    }

    @Test
    void importAndSaveUpdatesReleasedVersions() throws Exception
    {
        when(this.versionReleasedManager.updateReleasedVersions(this.advisory)).thenReturn(true);

        assertEquals(ADVISORY_REFERENCE, this.saver.importAndSave(ADVISORY_URL));

        // The release information lost by the import, e.g. when the version ranges are split in the external
        // advisory, is computed again and saved.
        verify(this.securityAdvisoriesManager).writeAdvisory(this.advisory);
        verify(this.securityAdvisoriesManager).writeAdvisoryImpactedPackagesReleaseInformation(this.advisory);
    }

    @Test
    void importAndSaveWithoutNewReleasedVersion() throws Exception
    {
        assertEquals(ADVISORY_REFERENCE, this.saver.importAndSave(ADVISORY_URL));

        verify(this.securityAdvisoriesManager).writeAdvisory(this.advisory);
        verify(this.securityAdvisoriesManager, never()).writeAdvisoryImpactedPackagesReleaseInformation(any());
    }
}
