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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.bridge.event.DocumentCreatingEvent;
import org.xwiki.bridge.event.DocumentUpdatingEvent;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.event.AdvisoryImportingEvent;
import org.xwiki.contrib.securityadvisory.internal.SecurityAdvisoryApplicationClassMandatoryDocumentInitializer;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.observation.ObservationContext;
import org.xwiki.observation.event.CancelableEvent;
import org.xwiki.refactoring.event.DocumentRenamingEvent;
import org.xwiki.security.authorization.Right;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.test.MockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.InjectMockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.OldcoreTest;
import com.xpn.xwiki.test.reference.ReferenceComponentList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link AdvisoryLinkListener}.
 *
 * @version $Id$
 */
@OldcoreTest
@ReferenceComponentList
class AdvisoryLinkListenerTest
{
    private static final SpaceReference SECURITY_SPACE =
        new SpaceReference("xwiki", "SecurityAdvisoryApplication", "SecurityEntries");

    private static final SpaceReference PUBLIC_SPACE =
        new SpaceReference("xwiki", "SecurityAdvisoryApplication", "DisclosedEntries");

    private static final DocumentReference ENTRY = new DocumentReference("entry1", SECURITY_SPACE);

    private static final DocumentReference OTHER_ENTRY = new DocumentReference("GHSA-aaaa-bbbb-cccc", SECURITY_SPACE);

    private static final String ADVISORY_LINK =
        "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-aaaa-bbbb-cccc";

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @InjectMockComponents
    private AdvisoryLinkListener listener;

    @MockComponent
    private AdvisoryLinkChecker advisoryLinkChecker;

    @MockComponent
    private ObservationContext observationContext;

    @InjectMockitoOldcore
    private MockitoOldcore oldcore;

    @BeforeEach
    void setUp() throws Exception
    {
        // Any lookup finds a duplicate, so that the accepted saves are accepted whatever they look for.
        when(this.advisoryLinkChecker.getDuplicates(any(), any())).thenReturn(List.of(OTHER_ENTRY));
        when(this.oldcore.getMockContextualAuthorizationManager().hasAccess(Right.VIEW, OTHER_ENTRY)).thenReturn(true);
    }

    /**
     * Only the lookup of the advisory of the saved entry finds a duplicate, so that the refused saves are refused for
     * the right reason.
     */
    private void onlyEntryHasDuplicate() throws Exception
    {
        when(this.advisoryLinkChecker.getDuplicates(any(), any())).thenReturn(List.of());
        when(this.advisoryLinkChecker.getDuplicates(ENTRY, ADVISORY_LINK)).thenReturn(List.of(OTHER_ENTRY));
    }

    private XWikiDocument entry(DocumentReference reference, String link) throws Exception
    {
        XWikiDocument document = new XWikiDocument(reference);
        document.newXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE,
            this.oldcore.getXWikiContext()).setStringValue(
                SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK, link);
        return document;
    }

    private XWikiDocument updatedEntry(String previousLink, String link) throws Exception
    {
        XWikiDocument previous = entry(ENTRY, previousLink);
        previous.setNew(false);
        XWikiDocument document = entry(ENTRY, link);
        document.setOriginalDocument(previous);
        return document;
    }

    @Test
    void refuseCreatingAnEntryForAnAdvisoryAlreadyHeld() throws Exception
    {
        onlyEntryHasDuplicate();
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(ENTRY, ADVISORY_LINK), null);

        assertTrue(event.isCanceled());
        assertEquals("The advisory [" + ADVISORY_LINK + "] is already held by " + List.of(OTHER_ENTRY)
            + ": update that entry instead of creating another one.", event.getReason());
    }

    @Test
    void refuseSettingTheLinkOfAnAdvisoryAlreadyHeld() throws Exception
    {
        onlyEntryHasDuplicate();
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry("1.3.0,1.2.4", ADVISORY_LINK), null);

        assertTrue(event.isCanceled());
    }

    @Test
    void refuseWithoutNamingTheDuplicatesTheUserCannotView() throws Exception
    {
        onlyEntryHasDuplicate();
        when(this.oldcore.getMockContextualAuthorizationManager().hasAccess(eq(Right.VIEW), any())).thenReturn(false);
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(ENTRY, ADVISORY_LINK), null);

        assertTrue(event.isCanceled());
        assertEquals("The advisory [" + ADVISORY_LINK + "] is already held by another entry.", event.getReason());
    }

    @Test
    void acceptEditingAnEntryWithoutChangingItsLink() throws Exception
    {
        // The entries already holding the same advisory can still be edited, e.g. to merge them.
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry(ADVISORY_LINK, ADVISORY_LINK), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void acceptLinksNotPointingToAnAdvisory() throws Exception
    {
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry(ADVISORY_LINK, "1.3.0,1.2.4"), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void refuseSettingTheLinkOfAPublishedEntryToAnAdvisoryAlreadyHeld() throws Exception
    {
        DocumentReference published = new DocumentReference("entry1", PUBLIC_SPACE);
        when(this.advisoryLinkChecker.getDuplicates(any(), any())).thenReturn(List.of());
        when(this.advisoryLinkChecker.getDuplicates(published, ADVISORY_LINK)).thenReturn(List.of(OTHER_ENTRY));
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(published, ADVISORY_LINK), null);

        assertTrue(event.isCanceled());
    }

    @Test
    void acceptPublications() throws Exception
    {
        // The checker doesn't report an entry and the page it's published to as duplicates of each other.
        when(this.advisoryLinkChecker.getDuplicates(any(), any())).thenReturn(List.of());
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(new DocumentReference("entry1", PUBLIC_SPACE), ADVISORY_LINK), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void acceptImports() throws Exception
    {
        when(this.observationContext.isIn(any(AdvisoryImportingEvent.class))).thenReturn(true);
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(ENTRY, ADVISORY_LINK), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void acceptRenames() throws Exception
    {
        // A rename creates the new page while the old one, holding the same advisory, still exists.
        when(this.observationContext.isIn(any(DocumentRenamingEvent.class))).thenReturn(true);
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(ENTRY, ADVISORY_LINK), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void acceptTheSaveWhenTheDuplicatesCannotBeLookedFor() throws Exception
    {
        when(this.advisoryLinkChecker.getDuplicates(any(), any()))
            .thenThrow(new SecurityAdvisoryException("Query failed"));
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(ENTRY, ADVISORY_LINK), null);

        assertFalse(event.isCanceled());
        assertEquals("Failed to look for the other entries holding the advisory [" + ADVISORY_LINK + "]: "
            + "[SecurityAdvisoryException: Query failed].", this.logCapture.getMessage(0));
    }
}
