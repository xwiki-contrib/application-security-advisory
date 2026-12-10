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
import java.util.Optional;

import org.apache.commons.lang3.tuple.Pair;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.InOrder;
import org.xwiki.bridge.event.DocumentCreatedEvent;
import org.xwiki.contrib.securityadvisory.AdvisoryReference;
import org.xwiki.contrib.securityadvisory.Credit;
import org.xwiki.contrib.securityadvisory.ExternalUser;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.Weakness;
import org.xwiki.contrib.securityadvisory.event.AdvisoryImportedEvent;
import org.xwiki.contrib.securityadvisory.event.AdvisoryImportingEvent;
import org.xwiki.contrib.securityadvisory.event.AdvisoryStateChangedEvent;
import org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinkChecker;
import org.xwiki.contrib.securityadvisory.internal.assignee.ExternalUserMappingStore;
import org.xwiki.contrib.securityadvisory.internal.assignee.UserPropertyConverter;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.observation.ObservationManager;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.test.LogLevel;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.user.UserReference;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.test.MockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.InjectMockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.OldcoreTest;
import com.xpn.xwiki.test.reference.ReferenceComponentList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link DefaultSecurityAdvisoriesManager}.
 *
 * @version $Id$
 */
@OldcoreTest
@ReferenceComponentList
class DefaultSecurityAdvisoriesManagerTest
{
    private static final DocumentReference ADVISORY_REFERENCE =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"), "GHSA-test");

    private static final DocumentReference PUBLIC_REFERENCE =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "DisclosedEntries"), "GHSA-test");

    private static final List<ExternalUser> EXTERNAL_USERS =
        List.of(new ExternalUser("github", "42", "reporter"), new ExternalUser("github", "1478232", "surli"));

    private static final String ADVISORY_LINK =
        "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-dddd-eeee-ffff";

    @InjectMockComponents
    private DefaultSecurityAdvisoriesManager manager;

    @MockComponent
    private DisclosedAdvisoryPublisher publisher;

    @MockComponent
    private QueryManager queryManager;

    @MockComponent
    private ExternalUserMappingStore externalUserMappingStore;

    @MockComponent
    private UserPropertyConverter userPropertyConverter;

    @MockComponent
    private ObservationManager observationManager;

    @MockComponent
    private AdvisoryLinkChecker advisoryLinkChecker;

    @InjectMockitoOldcore
    private MockitoOldcore oldcore;

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    private UserReference mappedUser;

    @BeforeEach
    void setUp() throws Exception
    {
        this.mappedUser = mock(UserReference.class);
        when(this.externalUserMappingStore.resolveAssignee(EXTERNAL_USERS)).thenReturn(Optional.of(this.mappedUser));
        when(this.userPropertyConverter.serialize(eq(this.mappedUser), any(EntityReference.class)))
            .thenReturn("XWiki.surli");
        when(this.userPropertyConverter.resolve(eq("XWiki.surli"), any(EntityReference.class)))
            .thenReturn(Optional.of(this.mappedUser));
        when(this.userPropertyConverter.resolve(eq(""), any(EntityReference.class))).thenReturn(Optional.empty());
    }

    private SecurityAdvisory importedAdvisory()
    {
        return new SecurityAdvisory(ADVISORY_REFERENCE)
            .setState(SecurityAdvisory.State.DRAFT)
            .setTitle("Title")
            .setContent("Content")
            .setAdvisoryLink(ADVISORY_LINK)
            .setProduct("xwiki-platform")
            .setSeverity("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")
            .setCveId("CVE-2026-0001")
            .setExternalUsers(EXTERNAL_USERS);
    }

    private BaseObject getAdvisoryObject() throws Exception
    {
        XWikiDocument document =
            this.oldcore.getSpyXWiki().getDocument(ADVISORY_REFERENCE, this.oldcore.getXWikiContext());
        return document.getXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
    }

    @Test
    void writeAndLoadAssigneeFromExternalUsers() throws Exception
    {
        this.manager.writeAdvisory(importedAdvisory());

        assertEquals("XWiki.surli", getAdvisoryObject().getLargeStringValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ASSIGNEE));

        // The external users are registered, so that administrators can map them.
        for (ExternalUser externalUser : EXTERNAL_USERS) {
            verify(this.externalUserMappingStore).register(externalUser);
        }

        SecurityAdvisory loadedAdvisory = this.manager.loadAdvisory(ADVISORY_REFERENCE).orElseThrow();
        assertEquals(this.mappedUser, loadedAdvisory.getAssignee());
        assertEquals(EXTERNAL_USERS, loadedAdvisory.getExternalUsers());
    }

    @Test
    void writeAdvisorySavesInsideImportEvents() throws Exception
    {
        this.oldcore.notifyDocumentCreatedEvent(true);
        SecurityAdvisory advisory = importedAdvisory();

        this.manager.writeAdvisory(advisory);

        // The listeners of the save know that the advisory is imported.
        XWikiContext context = this.oldcore.getXWikiContext();
        InOrder inOrder = inOrder(this.observationManager);
        inOrder.verify(this.observationManager).notify(any(AdvisoryImportingEvent.class), eq(advisory), eq(context));
        inOrder.verify(this.observationManager).notify(any(DocumentCreatedEvent.class), any(), any());
        inOrder.verify(this.observationManager).notify(any(AdvisoryImportedEvent.class), eq(advisory), eq(context));
    }

    @Test
    void writeAdvisoryKeepsExistingAssignee() throws Exception
    {
        this.manager.writeAdvisory(importedAdvisory().setExternalUsers(List.of()));
        BaseObject advisoryObject = getAdvisoryObject();
        assertEquals("", advisoryObject.getLargeStringValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ASSIGNEE));

        // The advisory is assigned by hand, then imported again: the import must not revert the assignee.
        XWikiDocument document = advisoryObject.getOwnerDocument();
        advisoryObject.setLargeStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ASSIGNEE,
            "XWiki.someone");
        this.oldcore.getSpyXWiki().saveDocument(document, this.oldcore.getXWikiContext());

        this.manager.writeAdvisory(importedAdvisory());

        assertEquals("XWiki.someone", getAdvisoryObject().getLargeStringValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ASSIGNEE));
        verify(this.externalUserMappingStore, never()).resolveAssignee(EXTERNAL_USERS);
    }

    @Test
    void writeAdvisoryKeepsExistingComputeEmbargoDate() throws Exception
    {
        this.manager.writeAdvisory(importedAdvisory().setComputeEmbargoDate(true));
        BaseObject advisoryObject = getAdvisoryObject();
        assertEquals(1, advisoryObject.getIntValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_COMPUTE_EMBARGO_DATE));

        // The embargo date is set by hand, which disables its computation, then the advisory is imported again: the
        // import must not enable the computation back, or the embargo date set by hand would be overwritten.
        XWikiDocument document = advisoryObject.getOwnerDocument();
        advisoryObject.setIntValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_COMPUTE_EMBARGO_DATE, 0);
        this.oldcore.getSpyXWiki().saveDocument(document, this.oldcore.getXWikiContext());

        this.manager.writeAdvisory(importedAdvisory().setComputeEmbargoDate(true));

        assertFalse(this.manager.loadAdvisory(ADVISORY_REFERENCE).orElseThrow().isComputeEmbargoDate());
    }

    @Test
    void writeAdvisoryExternalUsersKeepsOtherData() throws Exception
    {
        // An advisory imported before the external users existed, then changed in the wiki and protected from being
        // overridden by the import.
        XWikiDocument document = createAdvisory(ADVISORY_REFERENCE, "ANNOUNCED");
        document.setTitle("Title edited in the wiki");
        document.setContent("Content edited in the wiki");
        document.getXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE)
            .setIntValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.PREVENT_OVERRIDE, 1);
        this.oldcore.getSpyXWiki().saveDocument(document, this.oldcore.getXWikiContext());

        assertTrue(this.manager.writeAdvisoryExternalUsers(
            new SecurityAdvisory(ADVISORY_REFERENCE).setExternalUsers(EXTERNAL_USERS)));

        SecurityAdvisory loadedAdvisory = this.manager.loadAdvisory(ADVISORY_REFERENCE).orElseThrow();
        assertEquals(EXTERNAL_USERS, loadedAdvisory.getExternalUsers());
        assertEquals(this.mappedUser, loadedAdvisory.getAssignee());
        for (ExternalUser externalUser : EXTERNAL_USERS) {
            verify(this.externalUserMappingStore).register(externalUser);
        }

        XWikiDocument updatedDocument =
            this.oldcore.getSpyXWiki().getDocument(ADVISORY_REFERENCE, this.oldcore.getXWikiContext());
        assertEquals("Title edited in the wiki", updatedDocument.getTitle());
        assertEquals("Content edited in the wiki", updatedDocument.getContent());
        assertEquals(SecurityAdvisory.State.ANNOUNCED, loadedAdvisory.getState());
        assertEquals(ADVISORY_LINK, loadedAdvisory.getAdvisoryLink());
        assertEquals(1, getAdvisoryObject().getIntValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.PREVENT_OVERRIDE));

        // Writing the same external users again doesn't save a new version.
        String version = updatedDocument.getVersion();
        assertFalse(this.manager.writeAdvisoryExternalUsers(
            new SecurityAdvisory(ADVISORY_REFERENCE).setExternalUsers(EXTERNAL_USERS)));
        assertEquals(version,
            this.oldcore.getSpyXWiki().getDocument(ADVISORY_REFERENCE, this.oldcore.getXWikiContext()).getVersion());
    }

    @Test
    void writeAdvisorySavesOnlyWhenTheImportedDataChanged() throws Exception
    {
        this.manager.writeAdvisory(importedAdvisory());
        String version = getAdvisoryObject().getOwnerDocument().getVersion();

        // Importing the same data again doesn't save an empty revision.
        this.manager.writeAdvisory(importedAdvisory());
        assertEquals(version, getAdvisoryObject().getOwnerDocument().getVersion());

        // Importing changed data saves a new revision.
        this.manager.writeAdvisory(importedAdvisory().setContent("Content edited in GitHub"));
        XWikiDocument document = getAdvisoryObject().getOwnerDocument();
        assertNotEquals(version, document.getVersion());
        assertEquals("Content edited in GitHub", document.getContent());
    }

    @Test
    void writeAdvisoryReplacesOnlyTheImportedCveData() throws Exception
    {
        this.manager.writeAdvisory(importedAdvisory()
            .setSourceRepository("https://github.com/xwiki/xwiki-platform")
            .setWeaknesses(List.of(new Weakness("CWE-94", "Improper Control of Generation of Code")))
            .setCredits(List.of(new Credit("Clément Christiaens", "finder"))));

        // The CVE data that isn't imported is entered by hand.
        XWikiContext context = this.oldcore.getXWikiContext();
        BaseObject advisoryObject = getAdvisoryObject();
        XWikiDocument document = advisoryObject.getOwnerDocument();
        advisoryObject.setLargeStringValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CVE_DESCRIPTION, "CVE description");
        advisoryObject.setLargeStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_WORKAROUND,
            "Workaround");
        advisoryObject.setLargeStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_SOLUTION,
            "Solution");
        advisoryObject.setLargeStringValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CONFIGURATION, "Configuration");
        BaseObject patch = document.newXObject(ReferenceClassMandatoryDocumentInitializer.CLASS_REFERENCE, context);
        patch.setStringValue(ReferenceClassMandatoryDocumentInitializer.KIND, "patch");
        patch.setStringValue(ReferenceClassMandatoryDocumentInitializer.URL, "https://github.com/commit");
        BaseObject custom = document.newXObject(ReferenceClassMandatoryDocumentInitializer.CLASS_REFERENCE, context);
        custom.setStringValue(ReferenceClassMandatoryDocumentInitializer.URL, "https://example.org");
        custom.setStringValue(ReferenceClassMandatoryDocumentInitializer.NAME, "Example");
        this.oldcore.getSpyXWiki().saveDocument(document, context);

        this.manager.writeAdvisory(importedAdvisory()
            .setSourceRepository("https://github.com/xwiki/xwiki-commons")
            .setWeaknesses(List.of(new Weakness("CWE-79", "Cross-site Scripting")))
            .setCredits(List.of(new Credit("@reporter", "reporter"))));

        SecurityAdvisory advisory = this.manager.loadAdvisory(ADVISORY_REFERENCE).orElseThrow();
        assertEquals("Title", advisory.getTitle());
        assertEquals("https://github.com/xwiki/xwiki-commons", advisory.getSourceRepository());
        assertEquals(List.of(new Weakness("CWE-79", "Cross-site Scripting")), advisory.getWeaknesses());
        assertEquals(List.of(new Credit("@reporter", "reporter")), advisory.getCredits());
        assertEquals("CVE description", advisory.getCveDescription());
        assertEquals("Workaround", advisory.getWorkaround());
        assertEquals("Solution", advisory.getSolution());
        assertEquals("Configuration", advisory.getConfiguration());
        assertEquals(List.of(
            new AdvisoryReference(AdvisoryReference.Kind.PATCH, "https://github.com/commit", ""),
            new AdvisoryReference(AdvisoryReference.Kind.CUSTOM, "https://example.org", "Example")),
            advisory.getReferences());
    }

    private XWikiDocument createAdvisory(DocumentReference reference, String state) throws Exception
    {
        XWikiContext context = this.oldcore.getXWikiContext();
        XWikiDocument document = new XWikiDocument(reference);
        BaseObject advisoryObject =
            document.newXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE, context);
        advisoryObject.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE, state);
        advisoryObject.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK,
            ADVISORY_LINK);
        this.oldcore.getSpyXWiki().saveDocument(document, context);
        return document;
    }

    private String getState(DocumentReference reference) throws Exception
    {
        return this.oldcore.getSpyXWiki().getDocument(reference, this.oldcore.getXWikiContext())
            .getXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE)
            .getStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE);
    }

    @Test
    void setStatusDisclosedPublishesTheAdvisory() throws Exception
    {
        createAdvisory(ADVISORY_REFERENCE, "DISCLOSABLE");
        createAdvisory(PUBLIC_REFERENCE, "DISCLOSED");
        when(this.publisher.publish(ADVISORY_REFERENCE)).thenReturn(PUBLIC_REFERENCE);
        SecurityAdvisory advisory = this.manager.loadAdvisory(ADVISORY_REFERENCE).get();

        this.manager.setStatus(advisory, SecurityAdvisory.State.DISCLOSED);

        verify(this.publisher).publish(ADVISORY_REFERENCE);
        // The publisher is the one saving the new state.
        assertEquals("DISCLOSABLE", getState(ADVISORY_REFERENCE));
        verify(this.observationManager).notify(any(AdvisoryStateChangedEvent.class),
            argThat((SecurityAdvisory source) -> PUBLIC_REFERENCE.equals(source.getHolderReference())),
            eq(Pair.of(SecurityAdvisory.State.DISCLOSABLE, SecurityAdvisory.State.DISCLOSED)));
    }

    @Test
    void setStatusOtherThanDisclosedDoesNotPublish() throws Exception
    {
        createAdvisory(ADVISORY_REFERENCE, "DISCLOSABLE");
        SecurityAdvisory advisory = this.manager.loadAdvisory(ADVISORY_REFERENCE).get();

        this.manager.setStatus(advisory, SecurityAdvisory.State.ANNOUNCED);

        verify(this.publisher, never()).publish(any());
        assertEquals("ANNOUNCED", getState(ADVISORY_REFERENCE));
    }

    @Test
    void findExistingAdvisoryIgnoresPublishedOriginals() throws Exception
    {
        createAdvisory(ADVISORY_REFERENCE, "DISCLOSED");
        createAdvisory(PUBLIC_REFERENCE, "DISCLOSED");
        when(this.publisher.isPublishedOriginal(argThat(
            (XWikiDocument document) -> ADVISORY_REFERENCE.equals(document.getDocumentReference())))).thenReturn(true);

        Query query = mock(Query.class);
        when(this.queryManager.createQuery(anyString(), any())).thenReturn(query);
        when(query.bindValue("advisoryUrl", ADVISORY_LINK)).thenReturn(query);
        when(query.execute()).thenReturn(List.of(
            "xwiki:SecurityAdvisoryApplication.SecurityEntries.GHSA-test",
            "xwiki:SecurityAdvisoryApplication.DisclosedEntries.GHSA-test"));

        Optional<SecurityAdvisory> result = this.manager.findExistingAdvisory(ADVISORY_LINK);

        assertTrue(result.isPresent());
        assertEquals(PUBLIC_REFERENCE, result.get().getHolderReference());
    }

    private void mockExactLinkQuery(List<String> result) throws Exception
    {
        Query query = mock(Query.class);
        when(this.queryManager.createQuery(anyString(), any())).thenReturn(query);
        when(query.bindValue(anyString(), any())).thenReturn(query);
        when(query.execute()).thenReturn((List) result);
    }

    @Test
    void findExistingAdvisoryFindsTheEntryHoldingTheAdvisoryUnderAnotherLink() throws Exception
    {
        DocumentReference manualReference = new DocumentReference("xwiki",
            List.of("SecurityAdvisoryApplication", "SecurityEntries"), "manual-entry");
        XWikiDocument manualEntry = createAdvisory(manualReference, "ANNOUNCED");
        manualEntry.getXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE)
            .setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK,
                ADVISORY_LINK + "/");
        this.oldcore.getSpyXWiki().saveDocument(manualEntry, this.oldcore.getXWikiContext());
        mockExactLinkQuery(List.of());
        when(this.advisoryLinkChecker.getEntries("GHSA-dddd-eeee-ffff")).thenReturn(List.of(manualReference));

        Optional<SecurityAdvisory> existing = this.manager.findExistingAdvisory(ADVISORY_LINK);
        assertTrue(existing.isPresent());
        assertEquals(manualReference, existing.get().getHolderReference());
        assertEquals("The advisory [" + ADVISORY_LINK + "] is imported in [" + manualReference + "], whose advisory "
            + "link [" + ADVISORY_LINK + "/] doesn't match it exactly.", this.logCapture.getMessage(0));
    }

    @Test
    void findExistingAdvisoryWithoutMatchingEntry() throws Exception
    {
        mockExactLinkQuery(List.of());

        assertTrue(this.manager.findExistingAdvisory(ADVISORY_LINK).isEmpty());
        assertTrue(this.manager.findExistingAdvisory("1.3.0,1.2.4").isEmpty());
    }

    @Test
    void findExistingAdvisoryHeldBySeveralEntries() throws Exception
    {
        createAdvisory(ADVISORY_REFERENCE, "ANNOUNCED");
        mockExactLinkQuery(List.of("xwiki:SecurityAdvisoryApplication.SecurityEntries.GHSA-test"));
        DocumentReference duplicate = new DocumentReference("xwiki",
            List.of("SecurityAdvisoryApplication", "SecurityEntries"), "duplicate-entry");
        when(this.advisoryLinkChecker.getDuplicates(ADVISORY_REFERENCE, ADVISORY_LINK)).thenReturn(List.of(duplicate));

        assertEquals(ADVISORY_REFERENCE, this.manager.findExistingAdvisory(ADVISORY_LINK).get().getHolderReference());
        assertEquals("The advisory [" + ADVISORY_LINK + "] imported in [" + ADVISORY_REFERENCE + "] is also held by "
            + List.of(duplicate) + ": they should be merged.", this.logCapture.getMessage(0));
    }

    @Test
    void writeAdvisoryWarnsAboutLikelyDuplicates() throws Exception
    {
        DocumentReference manualReference = new DocumentReference("xwiki",
            List.of("SecurityAdvisoryApplication", "SecurityEntries"), "entry1");
        when(this.advisoryLinkChecker.getLikelyDuplicates(ADVISORY_REFERENCE, "Title", ADVISORY_LINK))
            .thenReturn(List.of(manualReference));

        this.manager.writeAdvisory(importedAdvisory());
        // Only the creation of the entry is reported.
        this.manager.writeAdvisory(importedAdvisory().setContent("Updated"));

        assertEquals(1, this.logCapture.size());
        assertEquals("The advisory [" + ADVISORY_LINK + "] is imported in the new entry [" + ADVISORY_REFERENCE
            + "], but it might already be held by " + List.of(manualReference) + ", whose advisory link doesn't "
            + "identify it: they should be merged.", this.logCapture.getMessage(0));
    }

    @Test
    void findExistingAdvisorySkipsThePublishedOriginals() throws Exception
    {
        DocumentReference otherReference = new DocumentReference("xwiki",
            List.of("SecurityAdvisoryApplication", "SecurityEntries"), "entry1");
        createAdvisory(ADVISORY_REFERENCE, "DISCLOSED");
        createAdvisory(otherReference, "ANNOUNCED");
        mockExactLinkQuery(List.of());
        when(this.advisoryLinkChecker.getEntries("GHSA-dddd-eeee-ffff"))
            .thenReturn(List.of(ADVISORY_REFERENCE, otherReference));
        when(this.publisher.isPublishedOriginal(argThat(
            (XWikiDocument document) -> ADVISORY_REFERENCE.equals(document.getDocumentReference())))).thenReturn(true);

        assertEquals(otherReference, this.manager.findExistingAdvisory(ADVISORY_LINK + "/").get().getHolderReference());
        assertEquals("The advisory [" + ADVISORY_LINK + "/] is imported in [" + otherReference + "], whose advisory "
            + "link [" + ADVISORY_LINK + "] doesn't match it exactly.", this.logCapture.getMessage(0));
    }

    @Test
    void importGoesOnWhenTheDuplicatesCannotBeLookedFor() throws Exception
    {
        when(this.advisoryLinkChecker.getDuplicates(any(), any()))
            .thenThrow(new SecurityAdvisoryException("Query failed"));
        when(this.advisoryLinkChecker.getLikelyDuplicates(any(), any(), any()))
            .thenThrow(new SecurityAdvisoryException("Query failed"));

        // The duplicates are only reported: a new advisory is still written, and an existing one still found.
        this.manager.writeAdvisory(importedAdvisory());
        assertFalse(this.oldcore.getSpyXWiki().getDocument(ADVISORY_REFERENCE, this.oldcore.getXWikiContext()).isNew());
        mockExactLinkQuery(List.of("xwiki:SecurityAdvisoryApplication.SecurityEntries.GHSA-test"));
        assertEquals(ADVISORY_REFERENCE, this.manager.findExistingAdvisory(ADVISORY_LINK).get().getHolderReference());

        assertEquals("Failed to look for the entries that might already hold the advisory [" + ADVISORY_LINK + "]: "
            + "[SecurityAdvisoryException: Query failed].", this.logCapture.getMessage(0));
        assertEquals("Failed to look for the other entries holding the advisory [" + ADVISORY_LINK + "]: "
            + "[SecurityAdvisoryException: Query failed].", this.logCapture.getMessage(1));
    }
}
