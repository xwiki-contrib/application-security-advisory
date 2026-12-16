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
package org.xwiki.contrib.securityadvisory.script;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.AdvisoryImporter;
import org.xwiki.contrib.securityadvisory.ExternalUser;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.VersionReleasedManager;
import org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinkChecker;
import org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinksCheckJobManager;
import org.xwiki.contrib.securityadvisory.internal.reimport.AdvisoriesReimportJobManager;
import org.xwiki.contrib.securityadvisory.internal.DisclosedAdvisoriesPublicationJobManager;
import org.xwiki.contrib.securityadvisory.internal.DisclosedAdvisoryPublisher;
import org.xwiki.contrib.securityadvisory.internal.assignee.AssigneeResolutionJobManager;
import org.xwiki.contrib.securityadvisory.internal.assignee.AssigneeResolver;
import org.xwiki.contrib.securityadvisory.internal.assignee.ExternalUserMappingStore;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.WikiReference;
import org.xwiki.security.authorization.AccessDeniedException;
import org.xwiki.security.authorization.ContextualAuthorizationManager;
import org.xwiki.security.authorization.Right;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.user.UserReference;
import org.xwiki.user.UserReferenceResolver;
import org.xwiki.user.UserReferenceSerializer;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.test.MockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.InjectMockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.OldcoreTest;
import com.xpn.xwiki.test.reference.ReferenceComponentList;

import jakarta.inject.Named;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link SecurityAdvisoryScriptService}.
 *
 * @version $Id$
 */
@OldcoreTest
@ReferenceComponentList
class SecurityAdvisoryScriptServiceTest
{
    private static final ExternalUser SURLI = new ExternalUser("github", "1478232", "surli");

    private static final DocumentReference USER_DOCUMENT = new DocumentReference("xwiki", "XWiki", "surli");

    private static final DocumentReference ADMIN_DOCUMENT = new DocumentReference("xwiki", "XWiki", "Admin");

    private static final DocumentReference ADVISORY_REFERENCE =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"), "GHSA-test");

    private static final String ADVISORY_URL =
        "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-test";

    private static final DocumentReference OTHER_REFERENCE =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"), "GHSA-other");

    @InjectMockComponents
    private SecurityAdvisoryScriptService scriptService;

    @MockComponent
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    @MockComponent
    private DisclosedAdvisoryPublisher disclosedAdvisoryPublisher;

    @MockComponent
    private AdvisoryImporter advisoryImporter;


    @MockComponent
    private VersionReleasedManager versionReleasedManager;

    @MockComponent
    private AssigneeResolver assigneeResolver;

    @MockComponent
    private AssigneeResolutionJobManager jobManager;

    @MockComponent
    private DisclosedAdvisoriesPublicationJobManager publicationJobManager;

    @MockComponent
    private ExternalUserMappingStore externalUserMappingStore;

    @MockComponent
    @Named("document")
    private UserReferenceResolver<DocumentReference> userReferenceResolver;

    @MockComponent
    private AdvisoryLinksCheckJobManager advisoryLinksCheckJobManager;

    @MockComponent
    private AdvisoriesReimportJobManager advisoriesReimportJobManager;

    @MockComponent
    private AdvisoryLinkChecker advisoryLinkChecker;

    @MockComponent
    @Named("document")
    private UserReferenceSerializer<DocumentReference> userReferenceSerializer;

    @InjectMockitoOldcore
    private MockitoOldcore oldcore;

    private ContextualAuthorizationManager authorization;

    private final SecurityAdvisory advisory = new SecurityAdvisory(ADVISORY_REFERENCE);

    private WikiReference wikiReference;

    private UserReference user;

    private UserReference admin;

    @BeforeEach
    void setUp() throws Exception
    {
        this.authorization = this.oldcore.getMockContextualAuthorizationManager();
        this.advisory.setState(SecurityAdvisory.State.DISCLOSABLE);
        when(this.securityAdvisoriesManager.loadAdvisory(ADVISORY_REFERENCE)).thenReturn(Optional.of(this.advisory));
        when(this.authorization.hasAccess(Right.EDIT, ADVISORY_REFERENCE)).thenReturn(true);
        when(this.disclosedAdvisoryPublisher.canPublish(ADVISORY_REFERENCE)).thenReturn(true);

        this.wikiReference = this.oldcore.getXWikiContext().getWikiReference();
        this.oldcore.getXWikiContext().setUserReference(ADMIN_DOCUMENT);
        this.user = mock(UserReference.class);
        this.admin = mock(UserReference.class);
        when(this.userReferenceResolver.resolve(USER_DOCUMENT)).thenReturn(this.user);
        when(this.userReferenceResolver.resolve(ADMIN_DOCUMENT)).thenReturn(this.admin);
    }

    @Test
    void importAndSaveAdvisoryUpdatesReleasedVersions() throws Exception
    {
        when(this.advisoryImporter.importAdvisory(ADVISORY_URL)).thenReturn(this.advisory);
        when(this.versionReleasedManager.updateReleasedVersions(this.advisory)).thenReturn(true);

        assertEquals(ADVISORY_REFERENCE, this.scriptService.importAndSaveAdvisory(ADVISORY_URL));

        // The release information lost by the import, e.g. when the version ranges are split in the external
        // advisory, is computed again and saved.
        verify(this.securityAdvisoriesManager).writeAdvisory(this.advisory);
        verify(this.securityAdvisoriesManager).writeAdvisoryImpactedPackagesReleaseInformation(this.advisory);
    }

    @Test
    void importAndSaveAdvisoryWithoutNewReleasedVersion() throws Exception
    {
        when(this.advisoryImporter.importAdvisory(ADVISORY_URL)).thenReturn(this.advisory);

        assertEquals(ADVISORY_REFERENCE, this.scriptService.importAndSaveAdvisory(ADVISORY_URL));

        verify(this.securityAdvisoriesManager).writeAdvisory(this.advisory);
        verify(this.securityAdvisoriesManager, never()).writeAdvisoryImpactedPackagesReleaseInformation(any());
    }

    @Test
    void setStatusDisclosed() throws Exception
    {
        assertTrue(this.scriptService.canDisclose(ADVISORY_REFERENCE));

        this.scriptService.setStatus(ADVISORY_REFERENCE, SecurityAdvisory.State.DISCLOSED);

        verify(this.securityAdvisoriesManager).setStatus(this.advisory, SecurityAdvisory.State.DISCLOSED);
    }

    @Test
    void setStatusWithoutEditRight() throws Exception
    {
        when(this.authorization.hasAccess(Right.EDIT, ADVISORY_REFERENCE)).thenReturn(false);

        SecurityAdvisoryException exception = assertThrows(SecurityAdvisoryException.class,
            () -> this.scriptService.setStatus(ADVISORY_REFERENCE, SecurityAdvisory.State.ANNOUNCED));

        assertEquals("The current user is not allowed to set the status [ANNOUNCED] on the advisory "
            + "[xwiki:SecurityAdvisoryApplication.SecurityEntries.GHSA-test].", exception.getMessage());
        verify(this.securityAdvisoriesManager, never()).setStatus(any(), any());
    }

    @Test
    void setStatusDisclosedWithoutRightToPublish() throws Exception
    {
        when(this.disclosedAdvisoryPublisher.canPublish(ADVISORY_REFERENCE)).thenReturn(false);

        assertFalse(this.scriptService.canDisclose(ADVISORY_REFERENCE));
        assertThrows(SecurityAdvisoryException.class,
            () -> this.scriptService.setStatus(ADVISORY_REFERENCE, SecurityAdvisory.State.DISCLOSED));

        verify(this.securityAdvisoriesManager, never()).setStatus(any(), any());
    }

    @Test
    void canDiscloseRequiresDisclosableState() throws Exception
    {
        this.advisory.setState(SecurityAdvisory.State.ANNOUNCED);

        assertFalse(this.scriptService.canDisclose(ADVISORY_REFERENCE));
        assertFalse(this.scriptService.canDisclose(OTHER_REFERENCE));
    }

    @Test
    void getUnpublishedDisclosedAdvisories() throws Exception
    {
        when(this.disclosedAdvisoryPublisher.getUnpublishedDisclosedAdvisories())
            .thenReturn(List.of(ADVISORY_REFERENCE, OTHER_REFERENCE));

        // Only administrators can see them.
        assertEquals(List.of(), this.scriptService.getUnpublishedDisclosedAdvisories());

        when(this.authorization.hasAccess(Right.ADMIN)).thenReturn(true);
        assertEquals(List.of(ADVISORY_REFERENCE, OTHER_REFERENCE),
            this.scriptService.getUnpublishedDisclosedAdvisories());
    }

    @Test
    void startDisclosedAdvisoriesPublication() throws Exception
    {
        JobStatus jobStatus = mock(JobStatus.class);
        when(this.publicationJobManager.startPublication()).thenReturn(jobStatus);
        when(this.publicationJobManager.getPublicationStatus()).thenReturn(jobStatus);

        assertSame(jobStatus, this.scriptService.startDisclosedAdvisoriesPublication());
        assertSame(jobStatus, this.scriptService.getDisclosedAdvisoriesPublicationStatus());
    }

    @Test
    void startDisclosedAdvisoriesPublicationRequiresAdmin() throws Exception
    {
        doThrow(AccessDeniedException.class).when(this.authorization).checkAccess(Right.ADMIN, this.wikiReference);

        assertThrows(AccessDeniedException.class, () -> this.scriptService.startDisclosedAdvisoriesPublication());

        verify(this.publicationJobManager, never()).startPublication();
    }

    @Test
    void mappingRequiresAdmin() throws Exception
    {
        doThrow(AccessDeniedException.class).when(this.authorization)
            .checkAccess(Right.ADMIN, this.wikiReference);

        assertThrows(AccessDeniedException.class, () -> this.scriptService.linkExternalUser(SURLI.hint(), SURLI.id(),
            SURLI.login(), USER_DOCUMENT, ADVISORY_REFERENCE));
        assertThrows(AccessDeniedException.class,
            () -> this.scriptService.setExternalUserArchived(SURLI.hint(), SURLI.id(), SURLI.login(), true));
        assertThrows(AccessDeniedException.class, () -> this.scriptService.startAssigneeResolution());

        verifyNoInteractions(this.externalUserMappingStore, this.assigneeResolver, this.jobManager);
    }

    @Test
    void linkExternalUser() throws Exception
    {
        this.scriptService.linkExternalUser(SURLI.hint(), SURLI.id(), SURLI.login(), USER_DOCUMENT,
            ADVISORY_REFERENCE);

        verify(this.externalUserMappingStore).setMapping(SURLI, this.user);
        verify(this.assigneeResolver).resolveAssignee(ADVISORY_REFERENCE, this.admin);
    }

    @Test
    void linkExternalUserWithoutAdvisory() throws Exception
    {
        this.scriptService.linkExternalUser(SURLI.hint(), SURLI.id(), SURLI.login(), USER_DOCUMENT, null);

        verify(this.externalUserMappingStore).setMapping(SURLI, this.user);
        verifyNoInteractions(this.assigneeResolver);
    }

    @Test
    void setExternalUserArchived() throws Exception
    {
        this.scriptService.setExternalUserArchived(SURLI.hint(), SURLI.id(), SURLI.login(), true);

        verify(this.externalUserMappingStore).setArchived(SURLI, true);
    }

    @Test
    void startAssigneeResolution() throws Exception
    {
        JobStatus jobStatus = mock(JobStatus.class);
        when(this.jobManager.startResolution(ADMIN_DOCUMENT)).thenReturn(jobStatus);

        assertSame(jobStatus, this.scriptService.startAssigneeResolution());
    }

    @Test
    void readMethodsRequireRights() throws Exception
    {
        when(this.assigneeResolver.countUnassignedAdvisories(any())).thenReturn(2);

        assertEquals(0, this.scriptService.countUnassignedAdvisories(SURLI.hint(), SURLI.id()));
        assertEquals(List.of(), this.scriptService.getUnmappedExternalUsers(ADVISORY_REFERENCE));

        when(this.authorization.hasAccess(Right.ADMIN, this.wikiReference))
            .thenReturn(true);
        assertEquals(2, this.scriptService.countUnassignedAdvisories(SURLI.hint(), SURLI.id()));
    }

    private void setScriptAuthor(DocumentReference author)
    {
        UserReference authorReference = mock(UserReference.class);
        when(this.userReferenceSerializer.serialize(authorReference)).thenReturn(author);
        XWikiDocument script = new XWikiDocument(new DocumentReference("xwiki", "Space", "Script"));
        script.getAuthors().setContentAuthor(authorReference);
        this.oldcore.getXWikiContext().put(XWikiDocument.CKEY_SDOC, script);
    }

    @Test
    void startAdvisoryLinksCheck() throws Exception
    {
        setScriptAuthor(ADMIN_DOCUMENT);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(Right.ADMIN, ADMIN_DOCUMENT, this.wikiReference))
            .thenReturn(true);
        when(this.authorization.hasAccess(Right.ADMIN, this.wikiReference)).thenReturn(true);
        JobStatus jobStatus = mock(JobStatus.class);
        when(this.advisoryLinksCheckJobManager.startCheck()).thenReturn(jobStatus);
        when(this.advisoryLinksCheckJobManager.getCheckStatus()).thenReturn(jobStatus);

        assertSame(jobStatus, this.scriptService.startAdvisoryLinksCheck());
        assertSame(jobStatus, this.scriptService.getAdvisoryLinksCheckStatus());
    }

    @Test
    void startAdvisoriesReimport() throws Exception
    {
        setScriptAuthor(ADMIN_DOCUMENT);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(Right.ADMIN, ADMIN_DOCUMENT, this.wikiReference))
            .thenReturn(true);
        when(this.authorization.hasAccess(Right.ADMIN, this.wikiReference)).thenReturn(true);
        JobStatus jobStatus = mock(JobStatus.class);
        when(this.advisoriesReimportJobManager.startReimport()).thenReturn(jobStatus);
        when(this.advisoriesReimportJobManager.getReimportStatus()).thenReturn(jobStatus);

        assertSame(jobStatus, this.scriptService.startAdvisoriesReimport());
        assertSame(jobStatus, this.scriptService.getAdvisoriesReimportStatus());
    }

    @Test
    void startAdvisoriesReimportRequiresAdminScriptAuthor() throws Exception
    {
        // An administrator views a page whose script was written by a simple user.
        setScriptAuthor(USER_DOCUMENT);
        when(this.authorization.hasAccess(Right.ADMIN, this.wikiReference)).thenReturn(true);
        when(this.advisoriesReimportJobManager.getReimportStatus()).thenReturn(mock(JobStatus.class));

        assertThrows(AccessDeniedException.class, () -> this.scriptService.startAdvisoriesReimport());
        assertNull(this.scriptService.getAdvisoriesReimportStatus());
        verify(this.advisoriesReimportJobManager, never()).startReimport();
    }

    @Test
    void startAdvisoryLinksCheckRequiresAdminUser() throws Exception
    {
        // A simple user views a page whose script was written by an administrator.
        setScriptAuthor(ADMIN_DOCUMENT);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(Right.ADMIN, ADMIN_DOCUMENT, this.wikiReference))
            .thenReturn(true);
        JobStatus jobStatus = mock(JobStatus.class);
        when(this.advisoryLinksCheckJobManager.getCheckStatus()).thenReturn(jobStatus);

        assertThrows(AccessDeniedException.class, () -> this.scriptService.startAdvisoryLinksCheck());
        assertNull(this.scriptService.getAdvisoryLinksCheckStatus());
        verify(this.advisoryLinksCheckJobManager, never()).startCheck();
    }

    @Test
    void startAdvisoryLinksCheckRequiresAdminScriptAuthor() throws Exception
    {
        // An administrator views a page whose script was written by a simple user.
        setScriptAuthor(USER_DOCUMENT);
        when(this.authorization.hasAccess(Right.ADMIN, this.wikiReference)).thenReturn(true);
        JobStatus jobStatus = mock(JobStatus.class);
        when(this.advisoryLinksCheckJobManager.getCheckStatus()).thenReturn(jobStatus);

        assertThrows(AccessDeniedException.class, () -> this.scriptService.startAdvisoryLinksCheck());
        assertNull(this.scriptService.getAdvisoryLinksCheckStatus());
        verify(this.advisoryLinksCheckJobManager, never()).startCheck();
    }

    @Test
    void startAdvisoryLinksCheckRefusesDroppedPermissions() throws Exception
    {
        setScriptAuthor(ADMIN_DOCUMENT);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(Right.ADMIN, ADMIN_DOCUMENT, this.wikiReference))
            .thenReturn(true);
        when(this.authorization.hasAccess(Right.ADMIN, this.wikiReference)).thenReturn(true);
        JobStatus jobStatus = mock(JobStatus.class);
        when(this.advisoryLinksCheckJobManager.getCheckStatus()).thenReturn(jobStatus);
        this.oldcore.getXWikiContext().dropPermissions();

        assertThrows(AccessDeniedException.class, () -> this.scriptService.startAdvisoryLinksCheck());
        assertNull(this.scriptService.getAdvisoryLinksCheckStatus());
        verify(this.advisoryLinksCheckJobManager, never()).startCheck();
    }

    private DocumentReference setUpDuplicates() throws Exception
    {
        String link = "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-aaaa-bbbb-cccc";
        this.advisory.setAdvisoryLink(link);
        DocumentReference hidden =
            new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"), "hidden");
        when(this.advisoryLinkChecker.getDuplicates(ADVISORY_REFERENCE, link))
            .thenReturn(List.of(OTHER_REFERENCE, hidden));
        setScriptAuthor(ADMIN_DOCUMENT);
        allowView(ADVISORY_REFERENCE);
        allowView(OTHER_REFERENCE);
        return hidden;
    }

    private void allowView(DocumentReference reference)
    {
        when(this.authorization.hasAccess(Right.VIEW, reference)).thenReturn(true);
        when(this.oldcore.getMockAuthorizationManager().hasAccess(Right.VIEW, ADMIN_DOCUMENT, reference))
            .thenReturn(true);
    }

    @Test
    void getDuplicates() throws Exception
    {
        DocumentReference hidden = setUpDuplicates();
        // The script author can view this one, but not the current user.
        when(this.oldcore.getMockAuthorizationManager().hasAccess(Right.VIEW, ADMIN_DOCUMENT, hidden))
            .thenReturn(true);

        // Only the duplicates the user can view are named, but the advisory has duplicates anyway.
        assertEquals(List.of(OTHER_REFERENCE), this.scriptService.getDuplicates(ADVISORY_REFERENCE));
        assertTrue(this.scriptService.hasDuplicates(ADVISORY_REFERENCE));

        when(this.authorization.hasAccess(Right.VIEW, OTHER_REFERENCE)).thenReturn(false);
        assertEquals(List.of(), this.scriptService.getDuplicates(ADVISORY_REFERENCE));
        assertTrue(this.scriptService.hasDuplicates(ADVISORY_REFERENCE));
    }

    @Test
    void getDuplicatesRequiresViewOfTheAdvisory() throws Exception
    {
        setUpDuplicates();
        when(this.authorization.hasAccess(Right.VIEW, ADVISORY_REFERENCE)).thenReturn(false);

        assertEquals(List.of(), this.scriptService.getDuplicates(ADVISORY_REFERENCE));
        assertFalse(this.scriptService.hasDuplicates(ADVISORY_REFERENCE));
    }

    @Test
    void getDuplicatesRequiresScriptAuthorView() throws Exception
    {
        setUpDuplicates();
        setScriptAuthor(USER_DOCUMENT);

        assertEquals(List.of(), this.scriptService.getDuplicates(ADVISORY_REFERENCE));
        assertFalse(this.scriptService.hasDuplicates(ADVISORY_REFERENCE));
    }

    @Test
    void getDuplicatesRefusesDroppedPermissions() throws Exception
    {
        setUpDuplicates();
        this.oldcore.getXWikiContext().dropPermissions();

        assertEquals(List.of(), this.scriptService.getDuplicates(ADVISORY_REFERENCE));
        assertFalse(this.scriptService.hasDuplicates(ADVISORY_REFERENCE));
    }

    @Test
    void isGitHubAdvisoryLink()
    {
        assertTrue(this.scriptService.isGitHubAdvisoryLink(
            "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-aaaa-bbbb-cccc"));
        assertFalse(this.scriptService.isGitHubAdvisoryLink("1.3.0,1.2.4"));
    }
}
