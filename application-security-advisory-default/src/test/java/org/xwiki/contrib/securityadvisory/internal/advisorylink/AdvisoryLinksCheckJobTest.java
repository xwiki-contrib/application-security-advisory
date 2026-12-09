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
package org.xwiki.contrib.securityadvisory.internal.advisorylink;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link AdvisoryLinksCheckJob}.
 *
 * @version $Id$
 */
@ComponentTest
class AdvisoryLinksCheckJobTest
{
    private static final List<String> SECURITY_SPACE = List.of("SecurityAdvisoryApplication", "SecurityEntries");

    private static final List<String> PUBLIC_SPACE = List.of("SecurityAdvisoryApplication", "DisclosedEntries");

    @RegisterExtension
    private final LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.INFO);

    @InjectMockComponents
    private AdvisoryLinksCheckJob job;

    @MockComponent
    private AdvisoryLinkChecker advisoryLinkChecker;

    @Test
    void reportTheEntriesToFix() throws Exception
    {
        DocumentReference withoutLink = new DocumentReference("xwiki", SECURITY_SPACE, "entry1");
        DocumentReference firstCopy = new DocumentReference("xwiki", PUBLIC_SPACE, "entry3");
        DocumentReference secondCopy = new DocumentReference("xwiki", PUBLIC_SPACE, "entry4");
        when(this.advisoryLinkChecker.getEntriesWithoutGitHubAdvisoryLink()).thenReturn(List.of(withoutLink));
        when(this.advisoryLinkChecker.getDuplicatedAdvisories())
            .thenReturn(Map.of("GHSA-dddd-eeee-ffff", List.of(firstCopy, secondCopy)));
        DocumentReference sameTitle = new DocumentReference("xwiki", SECURITY_SPACE, "entry5");
        when(this.advisoryLinkChecker.getLikelyDuplicatedEntries())
            .thenReturn(Map.of("Advisory title", List.of(withoutLink, sameTitle)));

        this.job.runInternal();

        assertEquals("The advisory link of the entry [xwiki:SecurityAdvisoryApplication.SecurityEntries.entry1] does "
            + "not point to a GitHub advisory.", this.logCapture.getMessage(0));
        assertEquals("The advisory [GHSA-dddd-eeee-ffff] is held by several entries: "
            + "[xwiki:SecurityAdvisoryApplication.DisclosedEntries.entry3, "
            + "xwiki:SecurityAdvisoryApplication.DisclosedEntries.entry4].", this.logCapture.getMessage(1));
        assertEquals("The entries [xwiki:SecurityAdvisoryApplication.SecurityEntries.entry1, "
            + "xwiki:SecurityAdvisoryApplication.SecurityEntries.entry5] have the same title [Advisory title] and "
            + "might hold the same advisory.", this.logCapture.getMessage(2));
        assertEquals("Found [1] entries whose advisory link does not point to a GitHub advisory, [1] advisories held "
            + "by several entries, and [1] titles shared by entries that might hold the same advisory.",
            this.logCapture.getMessage(3));
    }
}
