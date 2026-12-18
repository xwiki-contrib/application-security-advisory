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

import java.util.Optional;

import org.apache.commons.lang3.tuple.Pair;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.bridge.event.DocumentCreatingEvent;
import org.xwiki.bridge.event.DocumentUpdatedEvent;
import org.xwiki.bridge.event.DocumentUpdatingEvent;
import org.xwiki.container.Container;
import org.xwiki.container.Request;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.event.AdvisoryImportingEvent;
import org.xwiki.contrib.securityadvisory.event.AdvisoryStateChangedEvent;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.observation.ObservationContext;
import org.xwiki.observation.ObservationManager;
import org.xwiki.observation.event.CancelableEvent;
import org.xwiki.refactoring.event.DocumentRenamingEvent;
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
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ManualDisclosureListener}.
 *
 * @version $Id$
 */
@OldcoreTest
@ReferenceComponentList
class ManualDisclosureListenerTest
{
    private static final SpaceReference SECURITY_SPACE =
        new SpaceReference("xwiki", "SecurityAdvisoryApplication", "SecurityEntries");

    private static final DocumentReference ENTRY = new DocumentReference("entry1", SECURITY_SPACE);

    private static final DocumentReference PUBLIC_ENTRY = new DocumentReference("entry1",
        new SpaceReference("xwiki", "SecurityAdvisoryApplication", "DisclosedEntries"));

    private static final String DISCLOSABLE = SecurityAdvisory.State.DISCLOSABLE.name();

    private static final String DISCLOSED = SecurityAdvisory.State.DISCLOSED.name();

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @InjectMockComponents
    private ManualDisclosureListener listener;

    @MockComponent
    private DisclosedAdvisoryPublisher publisher;

    @MockComponent
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    @MockComponent
    private ObservationContext observationContext;

    @MockComponent
    private ObservationManager observationManager;

    @MockComponent
    private Container container;

    @InjectMockitoOldcore
    private MockitoOldcore oldcore;

    @BeforeEach
    void setUp() throws Exception
    {
        when(this.publisher.publish(ENTRY)).thenReturn(PUBLIC_ENTRY);
    }

    private XWikiDocument entry(String state) throws Exception
    {
        XWikiDocument document = new XWikiDocument(ENTRY);
        document.newXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE,
                this.oldcore.getXWikiContext())
            .setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE, state);
        return document;
    }

    private XWikiDocument updatedEntry(String previousState, String state) throws Exception
    {
        XWikiDocument previous = entry(previousState);
        previous.setNew(false);
        XWikiDocument document = entry(state);
        document.setOriginalDocument(previous);
        return document;
    }

    private void skipPublication(String value)
    {
        Request request = mock(Request.class);
        when(request.getParameter(ManualDisclosureListener.SKIP_PARAMETER)).thenReturn(value);
        when(this.container.getRequest()).thenReturn(request);
    }

    @Test
    void acceptDisclosingADisclosableAdvisory() throws Exception
    {
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry(DISCLOSABLE, DISCLOSED), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void refuseDisclosingAnAdvisoryThatIsNotDisclosable() throws Exception
    {
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry("ANNOUNCED", DISCLOSED), null);

        assertTrue(event.isCanceled());
        assertEquals("The advisory [" + ENTRY + "] cannot be disclosed from the state [ANNOUNCED]: only a "
            + "disclosable advisory can be disclosed.", event.getReason());
    }

    @Test
    void refuseCreatingADisclosedEntry() throws Exception
    {
        CancelableEvent event = new DocumentCreatingEvent();
        XWikiDocument document = entry(DISCLOSED);
        document.setOriginalDocument(new XWikiDocument(ENTRY));

        this.listener.onEvent(event, document, null);

        assertTrue(event.isCanceled());
        assertEquals("The advisory [" + ENTRY + "] cannot be disclosed from the state [null]: only a "
            + "disclosable advisory can be disclosed.", event.getReason());
    }

    @Test
    void refuseDisclosingAnAdvisoryThatCannotBePublished() throws Exception
    {
        XWikiDocument document = updatedEntry(DISCLOSABLE, DISCLOSED);
        doThrow(new SecurityAdvisoryException("The current user is not allowed to publish the advisory."))
            .when(this.publisher).checkPublishable(document);
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, document, null);

        assertTrue(event.isCanceled());
        assertEquals("The current user is not allowed to publish the advisory.", event.getReason());
    }

    @Test
    void publishOnceSaved() throws Exception
    {
        SecurityAdvisory publishedAdvisory = new SecurityAdvisory(PUBLIC_ENTRY);
        when(this.securityAdvisoriesManager.loadAdvisory(PUBLIC_ENTRY)).thenReturn(Optional.of(publishedAdvisory));

        this.listener.onEvent(new DocumentUpdatedEvent(), updatedEntry(DISCLOSABLE, DISCLOSED), null);

        verify(this.publisher).publish(ENTRY);
        verify(this.observationManager).notify(any(AdvisoryStateChangedEvent.class), eq(publishedAdvisory),
            eq(Pair.of(SecurityAdvisory.State.DISCLOSABLE, SecurityAdvisory.State.DISCLOSED)));
    }

    @Test
    void logThePublicationFailure() throws Exception
    {
        when(this.publisher.publish(ENTRY)).thenThrow(new SecurityAdvisoryException("Saving failed"));

        this.listener.onEvent(new DocumentUpdatedEvent(), updatedEntry(DISCLOSABLE, DISCLOSED), null);

        assertEquals("Failed to publish the advisory [" + ENTRY + "] disclosed by hand.",
            this.logCapture.getMessage(0));
        verify(this.observationManager, never()).notify(any(), any(), any());
    }

    @Test
    void ignoreTheOtherStates() throws Exception
    {
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry("DRAFT", "COMPLETED"), null);
        this.listener.onEvent(new DocumentUpdatedEvent(), updatedEntry("DRAFT", "COMPLETED"), null);

        assertFalse(event.isCanceled());
        verify(this.publisher, never()).publish(any());
    }

    @Test
    void ignoreTheEditsOfDisclosedAdvisories() throws Exception
    {
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry(DISCLOSED, DISCLOSED), null);
        this.listener.onEvent(new DocumentUpdatedEvent(), updatedEntry(DISCLOSED, DISCLOSED), null);

        assertFalse(event.isCanceled());
        verify(this.publisher, never()).publish(any());
    }

    @Test
    void ignoreThePublicationOfTheOriginal() throws Exception
    {
        // Publishing saves the original entry as disclosed, with a redirect to the published page.
        XWikiDocument document = updatedEntry(DISCLOSABLE, DISCLOSED);
        when(this.publisher.isPublishedOriginal(document)).thenReturn(true);
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, document, null);
        this.listener.onEvent(new DocumentUpdatedEvent(), document, null);

        assertFalse(event.isCanceled());
        verify(this.publisher, never()).publish(any());
    }

    @Test
    void ignoreThePublishedPage() throws Exception
    {
        when(this.publisher.isInPublicDataSpace(ENTRY)).thenReturn(true);
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(DISCLOSED), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void ignoreImports() throws Exception
    {
        // The advisories already published on GitHub are imported as disclosed.
        when(this.observationContext.isIn(any(AdvisoryImportingEvent.class))).thenReturn(true);
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(DISCLOSED), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void ignoreRenames() throws Exception
    {
        when(this.observationContext.isIn(any(DocumentRenamingEvent.class))).thenReturn(true);
        CancelableEvent event = new DocumentCreatingEvent();

        this.listener.onEvent(event, entry(DISCLOSED), null);

        assertFalse(event.isCanceled());
    }

    @Test
    void skipThePublicationWhenRequested() throws Exception
    {
        skipPublication("true");
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry("ANNOUNCED", DISCLOSED), null);
        this.listener.onEvent(new DocumentUpdatedEvent(), updatedEntry("ANNOUNCED", DISCLOSED), null);

        assertFalse(event.isCanceled());
        verify(this.publisher, never()).publish(any());
    }

    @Test
    void publishWhenTheSkipParameterIsNotTrue() throws Exception
    {
        skipPublication("false");
        CancelableEvent event = new DocumentUpdatingEvent();

        this.listener.onEvent(event, updatedEntry("ANNOUNCED", DISCLOSED), null);

        assertTrue(event.isCanceled());
    }
}
