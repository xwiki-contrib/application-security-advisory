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

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.AdvisoryImporter;
import org.xwiki.contrib.securityadvisory.ExternalUser;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.VersionReleasedManager;
import org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinkChecker;
import org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinksCheckJobManager;
import org.xwiki.contrib.securityadvisory.internal.DisclosedAdvisoriesPublicationJobManager;
import org.xwiki.contrib.securityadvisory.internal.DisclosedAdvisoryPublisher;
import org.xwiki.contrib.securityadvisory.internal.SecurityAdvisoryDataMigrator;
import org.xwiki.contrib.securityadvisory.internal.SecurityAdvisoryMigrationJob;
import org.xwiki.contrib.securityadvisory.internal.SecurityAdvisoryMigrationRequest;
import org.xwiki.contrib.securityadvisory.internal.assignee.AssigneeResolutionJobManager;
import org.xwiki.contrib.securityadvisory.internal.assignee.AssigneeResolver;
import org.xwiki.contrib.securityadvisory.internal.assignee.ExternalUserMappingStore;
import org.xwiki.contrib.securityadvisory.internal.cve.CveReadinessChecker;
import org.xwiki.contrib.securityadvisory.internal.cve.CveReadinessProblem;
import org.xwiki.contrib.securityadvisory.internal.cve.CveRecordExporter;
import org.xwiki.contrib.securityadvisory.internal.reimport.AdvisoriesReimportJobManager;
import org.xwiki.job.Job;
import org.xwiki.job.JobException;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.JobStatusStore;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.script.service.ScriptService;
import org.xwiki.security.authorization.AccessDeniedException;
import org.xwiki.security.authorization.AuthorizationManager;
import org.xwiki.security.authorization.ContextualAuthorizationManager;
import org.xwiki.security.authorization.Right;
import org.xwiki.user.UserReference;
import org.xwiki.user.UserReferenceResolver;

import com.xpn.xwiki.XWikiContext;

/**
 * Script service for security advisories.
 *
 * @version $Id$
 * @since 1.0
 */
@Component
@Named("securityadvisory")
@Singleton
@SuppressWarnings("checkstyle:ClassFanOutComplexity")
public class SecurityAdvisoryScriptService implements ScriptService
{
    private static final List<String> DEFAULT_ENTRIES_SPACE = Arrays.asList("SecurityAdvisoryApplication",
        "SecurityEntries");

    private static final List<String> DATA_MIGRATION_JOB_ID = Arrays.asList("securityadvisory", "datamigration");

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    @Inject
    private VersionReleasedManager versionReleasedManager;

    @Inject
    private AdvisoryImporter advisoryImporter;

    @Inject
    private SecurityAdvisoryDataMigrator dataMigrator;

    @Inject
    private JobExecutor jobExecutor;

    @Inject
    private JobStatusStore jobStatusStore;

    @Inject
    private AssigneeResolver assigneeResolver;

    @Inject
    private AssigneeResolutionJobManager jobManager;

    @Inject
    private ExternalUserMappingStore externalUserMappingStore;

    @Inject
    @Named("document")
    private UserReferenceResolver<DocumentReference> userReferenceResolver;

    @Inject
    private DisclosedAdvisoryPublisher disclosedAdvisoryPublisher;

    @Inject
    private DisclosedAdvisoriesPublicationJobManager publicationJobManager;

    @Inject
    private AdvisoryLinksCheckJobManager advisoryLinksCheckJobManager;

    @Inject
    private AdvisoriesReimportJobManager advisoriesReimportJobManager;

    @Inject
    private AdvisoryLinkChecker advisoryLinkChecker;

    @Inject
    private AuthorizationManager authorizationManager;

    @Inject
    private ContextualAuthorizationManager authorization;

    @Inject
    private SecurityAdvisoryConfiguration configuration;

    @Inject
    private CveReadinessChecker cveReadinessChecker;

    @Inject
    private CveRecordExporter cveRecordExporter;

    /**
     * Create a new unique advisory reference.
     *
     * @return a new unique document reference for an advisory to be created.
     */
    public DocumentReference getNewAdvisoryReference()
    {
        return new DocumentReference(UUID.randomUUID().toString(),
            new SpaceReference(contextProvider.get().getWikiReference().getName(),
            DEFAULT_ENTRIES_SPACE));
    }

    /**
     * Import the advisory located at the given URL and write its information as a new security advisory entry.
     * <p>
     * The released patched versions are then computed again: the import only keeps the release information of an
     * impacted package whose patched versions didn't change, so it's lost when the external advisory splits or
     * merges its version ranges.
     *
     * @param externalAdvisoryUrl the URL of the external advisory
     * @return the reference of the document where the advisory is saved
     * @throws SecurityAdvisoryException in case of problem to import or write the advisory
     * @since 2.0
     */
    public DocumentReference importAndSaveAdvisory(String externalAdvisoryUrl)
        throws SecurityAdvisoryException
    {
        SecurityAdvisory securityAdvisory = this.advisoryImporter.importAdvisory(externalAdvisoryUrl);
        this.securityAdvisoriesManager.writeAdvisory(securityAdvisory);
        if (this.versionReleasedManager.updateReleasedVersions(securityAdvisory)) {
            this.securityAdvisoriesManager.writeAdvisoryImpactedPackagesReleaseInformation(securityAdvisory);
        }
        return securityAdvisory.getHolderReference();
    }

    /**
     * Start an asynchronous job migrating all the existing security advisory documents from the legacy data model to
     * the new one. This moves the impacted packages information that was stored directly on the advisory object into
     * dedicated impacted package objects, and migrates the CVE identifier. If the migration job is already running, its
     * status is returned without starting a new one.
     *
     * @return the status of the migration job
     * @throws JobException in case of problem to start the job
     * @since 2.0
     */
    public JobStatus startDataMigration() throws JobException
    {
        Job runningJob = this.jobExecutor.getJob(DATA_MIGRATION_JOB_ID);
        if (runningJob != null) {
            return runningJob.getStatus();
        }
        return this.jobExecutor
            .execute(SecurityAdvisoryMigrationJob.JOBTYPE, new SecurityAdvisoryMigrationRequest(DATA_MIGRATION_JOB_ID))
            .getStatus();
    }

    /**
     * @return the status of the currently running or last executed data migration job, or {@code null} if the
     *     migration has never been run
     * @since 2.0
     */
    public JobStatus getDataMigrationStatus()
    {
        Job job = this.jobExecutor.getJob(DATA_MIGRATION_JOB_ID);
        if (job != null) {
            return job.getStatus();
        }
        return this.jobStatusStore.getJobStatus(DATA_MIGRATION_JOB_ID);
    }

    /**
     * @return the number of advisory documents that still hold legacy data and would be migrated
     * @throws SecurityAdvisoryException in case of problem to count the documents
     * @since 2.0
     */
    public long getDataMigrationCandidateCount() throws SecurityAdvisoryException
    {
        return this.dataMigrator.countDocumentsToMigrate();
    }

    /**
     * Compute and write release date information for the given advisory.
     * @param advisoryReference the advisory for which to compute information.
     * @return {@code true} if data have been updated, {@code false otherwise}.
     * @throws SecurityAdvisoryException in case of problem when loading information
     * @since 2.0
     */
    public boolean computeReleasedDateInformation(DocumentReference advisoryReference) throws SecurityAdvisoryException
    {
        boolean result = false;
        Optional<SecurityAdvisory> securityAdvisoryOpt = this.securityAdvisoriesManager.loadAdvisory(advisoryReference);
        if (securityAdvisoryOpt.isPresent()) {
            SecurityAdvisory securityAdvisory = securityAdvisoryOpt.get();
            boolean updated = this.versionReleasedManager.updateReleasedVersions(securityAdvisory);
            if (updated) {
                this.securityAdvisoriesManager.writeAdvisoryImpactedPackagesReleaseInformation(securityAdvisory);
                result = true;
            }
        }
        return result;
    }

    /**
     * Set the state of the advisory found thanks to the given reference. The current user needs edit right on the
     * advisory, and disclosing it also requires {@link #canDisclose(DocumentReference)}, since it publishes the
     * advisory in the public data space.
     *
     * @param advisoryReference the reference of the advisory.
     * @param state the new state to set.
     * @throws SecurityAdvisoryException if no advisory can be found, if the current user is not allowed to set this
     *     state, or in case of problem to set its state
     * @see SecurityAdvisoriesManager#setStatus(SecurityAdvisory, SecurityAdvisory.State)
     * @since 2.2.0
     */
    public void setStatus(DocumentReference advisoryReference, SecurityAdvisory.State state)
        throws SecurityAdvisoryException
    {
        if (!this.authorization.hasAccess(Right.EDIT, advisoryReference)
            || (state == SecurityAdvisory.State.DISCLOSED && !canDisclose(advisoryReference))) {
            throw new SecurityAdvisoryException(
                String.format("The current user is not allowed to set the status [%s] on the advisory [%s].", state,
                    advisoryReference));
        }
        Optional<SecurityAdvisory> securityAdvisoryOpt = this.securityAdvisoriesManager.loadAdvisory(advisoryReference);
        if (securityAdvisoryOpt.isPresent()) {
            this.securityAdvisoriesManager.setStatus(securityAdvisoryOpt.get(), state);
        } else {
            throw new SecurityAdvisoryException(String.format("Cannot find advisory with reference [%s]",
                 advisoryReference));
        }
    }

    /**
     * List the external users of the given advisory which prevent it from being assigned because they are not mapped
     * to an XWiki user.
     *
     * @param advisoryReference the reference of the advisory
     * @return the external users of the advisory without mapping, by order of priority, or an empty list if the
     *     advisory already has an assignee or if the current user cannot view it
     * @throws SecurityAdvisoryException in case of problem to load the advisory or to read the mapping
     * @since 2.3.0
     */
    public List<ExternalUser> getUnmappedExternalUsers(DocumentReference advisoryReference)
        throws SecurityAdvisoryException
    {
        List<ExternalUser> result = Collections.emptyList();
        if (this.authorization.hasAccess(Right.VIEW, advisoryReference)) {
            Optional<SecurityAdvisory> advisoryOpt = this.securityAdvisoriesManager.loadAdvisory(advisoryReference);
            if (advisoryOpt.isPresent()) {
                result = this.assigneeResolver.getUnmappedExternalUsers(advisoryOpt.get());
            }
        }
        return result;
    }

    /**
     * Only administrators can get this count, which is meant for the live data listing the external users.
     *
     * @param hint the hint of the external system the user belongs to (e.g. {@code github})
     * @param externalId the stable identifier of the user in the external system
     * @return the number of advisories without assignee the external user is involved in, or {@code 0} if the
     *     current user is not an administrator
     * @throws SecurityAdvisoryException in case of problem to query or load the advisories
     * @since 2.3.0
     */
    public int countUnassignedAdvisories(String hint, String externalId) throws SecurityAdvisoryException
    {
        int result = 0;
        if (this.authorization.hasAccess(Right.ADMIN, this.contextProvider.get().getWikiReference())) {
            result = this.assigneeResolver.countUnassignedAdvisories(new ExternalUser(hint, externalId, null));
        }
        return result;
    }

    /**
     * Map an external user to an XWiki user, replacing the existing mapping of the external user if any, and assign
     * the given advisory if it has no assignee yet. The other advisories without assignee are then assigned in the
     * background. Only administrators can create a mapping: it decides who is in charge of embargoed advisories.
     *
     * @param hint the hint of the external system the user belongs to (e.g. {@code github})
     * @param externalId the stable identifier of the user in the external system
     * @param login the login of the user in the external system
     * @param userReference the reference of the XWiki user to map the external user to
     * @param advisoryReference the reference of an advisory to assign right away, or {@code null}
     * @throws AccessDeniedException if the current user is not an administrator
     * @throws SecurityAdvisoryException in case of problem to save the mapping or the advisory
     * @since 2.3.0
     */
    public void linkExternalUser(String hint, String externalId, String login, DocumentReference userReference,
        DocumentReference advisoryReference) throws AccessDeniedException, SecurityAdvisoryException
    {
        XWikiContext context = this.contextProvider.get();
        this.authorization.checkAccess(Right.ADMIN, context.getWikiReference());

        UserReference user = this.userReferenceResolver.resolve(userReference);
        this.externalUserMappingStore.setMapping(new ExternalUser(hint, externalId, login), user);

        if (advisoryReference != null) {
            this.assigneeResolver.resolveAssignee(advisoryReference,
                this.userReferenceResolver.resolve(context.getUserReference()));
        }
    }

    /**
     * Archive or unarchive an external user: an archived external user is known not to be mappable, and is not
     * proposed for mapping anymore. Only administrators can archive an external user.
     *
     * @param hint the hint of the external system the user belongs to (e.g. {@code github})
     * @param externalId the stable identifier of the user in the external system
     * @param login the login of the user in the external system
     * @param archived {@code true} to archive the external user, {@code false} to unarchive it
     * @throws AccessDeniedException if the current user is not an administrator
     * @throws SecurityAdvisoryException in case of problem to save the external user
     * @since 2.3.0
     */
    public void setExternalUserArchived(String hint, String externalId, String login, boolean archived)
        throws AccessDeniedException, SecurityAdvisoryException
    {
        this.authorization.checkAccess(Right.ADMIN, this.contextProvider.get().getWikiReference());
        this.externalUserMappingStore.setArchived(new ExternalUser(hint, externalId, login), archived);
    }

    /**
     * Start a job assigning all the advisories without assignee from the mapping of their external users. Only
     * administrators can start it.
     *
     * @return the status of the started job
     * @throws AccessDeniedException if the current user is not an administrator
     * @throws JobException in case of problem to start the job
     * @since 2.3.0
     */
    public JobStatus startAssigneeResolution() throws AccessDeniedException, JobException
    {
        XWikiContext context = this.contextProvider.get();
        this.authorization.checkAccess(Right.ADMIN, context.getWikiReference());
        return this.jobManager.startResolution(context.getUserReference());
    }

    /**
     * @return the status of the currently running or last executed assignee resolution job, or {@code null} if it has
     *     never been run
     * @since 2.3.0
     */
    public JobStatus getAssigneeResolutionStatus()
    {
        return this.jobManager.getResolutionStatus();
    }

    /**
     * Check if the current user can disclose the given advisory: it must be disclosable, and the user needs edit right
     * both on the advisory and on the public data space where it gets published.
     *
     * @param advisoryReference the reference of the advisory
     * @return {@code true} if the current user can disclose the advisory
     * @throws SecurityAdvisoryException in case of problem to load the advisory
     * @since 2.3.0
     */
    public boolean canDisclose(DocumentReference advisoryReference) throws SecurityAdvisoryException
    {
        Optional<SecurityAdvisory> securityAdvisoryOpt = this.securityAdvisoriesManager.loadAdvisory(advisoryReference);
        return securityAdvisoryOpt.isPresent()
            && securityAdvisoryOpt.get().getState() == SecurityAdvisory.State.DISCLOSABLE
            && this.disclosedAdvisoryPublisher.canPublish(advisoryReference);
    }

    /**
     * @return the space where the advisories are stored until their disclosure
     * @since 2.3.1
     */
    public SpaceReference getSecurityDataSpace()
    {
        return this.configuration.getSecurityDataSpace();
    }

    /**
     * @return the space where disclosed advisories are published
     * @since 2.3.0
     */
    public SpaceReference getPublicDataSpace()
    {
        return this.configuration.getPublicDataSpace();
    }

    /**
     * @param advisoryReference the reference of an advisory located in the security data space
     * @return the reference of the page where the advisory is published once disclosed
     * @since 2.3.0
     */
    public DocumentReference getPublicReference(DocumentReference advisoryReference)
    {
        return this.disclosedAdvisoryPublisher.getPublicReference(advisoryReference);
    }

    /**
     * List the advisories that are disclosed but not published in the public data space yet, e.g. because they were
     * disclosed before the public data space existed. Only wiki administrators can list them.
     *
     * @return the references of the disclosed advisories to publish, or an empty list if the current user is not a
     *     wiki administrator
     * @throws SecurityAdvisoryException in case of problem to retrieve the advisories
     * @since 2.3.0
     */
    public List<DocumentReference> getUnpublishedDisclosedAdvisories() throws SecurityAdvisoryException
    {
        if (!this.authorization.hasAccess(Right.ADMIN)) {
            return List.of();
        }
        return this.disclosedAdvisoryPublisher.getUnpublishedDisclosedAdvisories();
    }

    /**
     * Start a background job publishing in the public data space all the advisories returned by
     * {@link #getUnpublishedDisclosedAdvisories()}, with the rights of the current user. A failure to publish an
     * advisory doesn't stop the publication of the others: it's reported in the job log. If such a job is already
     * running, its status is returned instead. Only wiki administrators can start it.
     *
     * @return the status of the started job, or of the running one
     * @throws AccessDeniedException if the current user is not a wiki administrator
     * @throws JobException in case of problem to start the job
     * @since 2.3.0
     */
    public JobStatus startDisclosedAdvisoriesPublication() throws AccessDeniedException, JobException
    {
        this.authorization.checkAccess(Right.ADMIN, this.contextProvider.get().getWikiReference());
        return this.publicationJobManager.startPublication();
    }

    /**
     * @return the status of the currently running or last executed publication of the disclosed advisories, or
     *     {@code null} if it has never been run
     * @since 2.3.0
     */
    public JobStatus getDisclosedAdvisoriesPublicationStatus()
    {
        return this.publicationJobManager.getPublicationStatus();
    }

    /**
     * @param advisoryLink the advisory link of a security entry
     * @return {@code true} if the link points to a GitHub advisory; otherwise the entry can be matched with its
     *     advisory when it's imported only if it's named after the advisory's GHSA identifier
     * @since 2.3.3
     */
    public boolean isGitHubAdvisoryLink(String advisoryLink)
    {
        return AdvisoryLinkChecker.isGitHubAdvisoryLink(advisoryLink);
    }

    /**
     * Check if other entries hold the same advisory as the given one, which prevents it from being disclosed until
     * they're merged with it, even when the current user cannot view them. The entries are queried: call it when
     * disclosing the advisory, not on each display of the entry.
     *
     * @param advisoryReference the reference of the advisory
     * @return {@code true} if other entries hold the same advisory, {@code false} otherwise or if the current user or
     *     the author of the calling script cannot view the advisory, or if the calling script dropped its permissions
     * @throws SecurityAdvisoryException in case of problem to load the advisory or to query the entries
     * @see #getDuplicates(DocumentReference)
     * @since 2.3.3
     */
    public boolean hasDuplicates(DocumentReference advisoryReference) throws SecurityAdvisoryException
    {
        return !findDuplicates(advisoryReference).isEmpty();
    }

    /**
     * Look for the other entries holding the same advisory as the given one, which prevent it from being disclosed
     * until they're merged with it. Only the entries that both the current user and the author of the calling script
     * can view are returned: use {@link #hasDuplicates(DocumentReference)} to know if there are others. The entries are
     * queried: call it when disclosing the advisory, not on each display of the entry.
     *
     * @param advisoryReference the reference of the advisory
     * @return the other entries holding the same advisory that the current user and the author of the calling script
     *     can view, or an empty list if they cannot view the advisory, or if the calling script dropped its
     *     permissions
     * @throws SecurityAdvisoryException in case of problem to load the advisory or to query the entries
     * @since 2.3.3
     */
    public List<DocumentReference> getDuplicates(DocumentReference advisoryReference) throws SecurityAdvisoryException
    {
        return findDuplicates(advisoryReference).stream().filter(this::canView).toList();
    }

    private List<DocumentReference> findDuplicates(DocumentReference advisoryReference)
        throws SecurityAdvisoryException
    {
        List<DocumentReference> result = Collections.emptyList();
        if (canView(advisoryReference)) {
            Optional<SecurityAdvisory> advisoryOpt = this.securityAdvisoriesManager.loadAdvisory(advisoryReference);
            if (advisoryOpt.isPresent()) {
                result = this.advisoryLinkChecker.getDuplicates(advisoryReference,
                    advisoryOpt.get().getAdvisoryLink());
            }
        }
        return result;
    }

    private boolean canView(DocumentReference reference)
    {
        XWikiContext context = this.contextProvider.get();
        return !context.hasDroppedPermissions() && this.authorization.hasAccess(Right.VIEW, reference)
            && this.authorizationManager.hasAccess(Right.VIEW, context.getAuthorReference(), reference);
    }

    /**
     * Start a background job going through all the security entries of the wiki, to report in its log the entries
     * whose advisory link does not point to a GitHub advisory, the advisories held by several entries, and the titles
     * shared by entries that might hold the same advisory. If such a job is already running, its status is returned
     * instead. Only wiki administrators can start it, from a script written by a wiki administrator that didn't drop
     * its permissions.
     *
     * @return the status of the started job, or of the running one
     * @throws AccessDeniedException if the current user or the author of the calling script is not a wiki
     *     administrator, or if the calling script dropped its permissions
     * @throws JobException in case of problem to start the job
     * @since 2.3.3
     */
    public JobStatus startAdvisoryLinksCheck() throws AccessDeniedException, JobException
    {
        XWikiContext context = this.contextProvider.get();
        if (!isAdministrator(context)) {
            throw new AccessDeniedException(Right.ADMIN, context.getUserReference(), context.getWikiReference());
        }
        return this.advisoryLinksCheckJobManager.startCheck();
    }

    /**
     * The log of the check lists security entries, so only wiki administrators can get it, from a script written by a
     * wiki administrator that didn't drop its permissions.
     *
     * @return the status of the currently running or last executed check of the advisory links, or {@code null} if it
     *     has never been run, or if the current user or the author of the calling script is not a wiki administrator,
     *     or if the calling script dropped its permissions
     * @since 2.3.3
     */
    public JobStatus getAdvisoryLinksCheckStatus()
    {
        return isAdministrator(this.contextProvider.get()) ? this.advisoryLinksCheckJobManager.getCheckStatus() : null;
    }

    /**
     * Start a background job importing again all the advisories of the configured repositories, whatever their last
     * update, to get their latest data, including the data of their CVE record. The entries preventing the override
     * of their data are left unchanged. If such a job is already running, its status is returned instead. Only wiki
     * administrators can start it, from a script written by a wiki administrator that didn't drop its permissions.
     *
     * @return the status of the started job, or of the running one
     * @throws AccessDeniedException if the current user or the author of the calling script is not a wiki
     *     administrator, or if the calling script dropped its permissions
     * @throws JobException in case of problem to start the job
     * @since 2.4.0
     */
    public JobStatus startAdvisoriesReimport() throws AccessDeniedException, JobException
    {
        XWikiContext context = this.contextProvider.get();
        if (!isAdministrator(context)) {
            throw new AccessDeniedException(Right.ADMIN, context.getUserReference(), context.getWikiReference());
        }
        return this.advisoriesReimportJobManager.startReimport();
    }

    /**
     * The log of the import lists security entries, so only wiki administrators can get it, from a script written by a
     * wiki administrator that didn't drop its permissions.
     *
     * @return the status of the currently running or last executed import of all the advisories, or {@code null} if
     *     it has never been run, or if the current user or the author of the calling script is not a wiki
     *     administrator, or if the calling script dropped its permissions
     * @since 2.4.0
     */
    public JobStatus getAdvisoriesReimportStatus()
    {
        return isAdministrator(this.contextProvider.get()) ? this.advisoriesReimportJobManager.getReimportStatus()
            : null;
    }

    private boolean isAdministrator(XWikiContext context)
    {
        return !context.hasDroppedPermissions() && this.authorization.hasAccess(Right.ADMIN, context.getWikiReference())
            && this.authorizationManager.hasAccess(Right.ADMIN, context.getAuthorReference(),
                context.getWikiReference());
    }

    /**
     * List the reasons why the given advisory cannot be exported as a CVE record yet. They're only reported from the
     * {@code COMPLETED} state on, and to users who can view the advisory.
     *
     * @param advisoryReference the reference of the advisory
     * @return the reasons why the advisory cannot be exported, empty if it can or if its state is before
     *     {@code COMPLETED} or {@code DISCARDED}
     * @throws SecurityAdvisoryException in case of problem to load the advisory
     * @throws AccessDeniedException if the current user or the author of the calling script cannot view the advisory
     * @since 2.4.0
     */
    public List<CveReadinessProblem> getCveReadinessProblems(DocumentReference advisoryReference)
        throws SecurityAdvisoryException, AccessDeniedException
    {
        this.authorization.checkAccess(Right.VIEW, advisoryReference);
        Optional<SecurityAdvisory> advisory = this.securityAdvisoriesManager.loadAdvisory(advisoryReference);
        if (advisory.isEmpty() || !this.cveReadinessChecker.isChecked(advisory.get())) {
            return List.of();
        }
        return this.cveReadinessChecker.check(advisory.get());
    }

    /**
     * Export the given advisory as its CVE record: the CNA container of the CVE JSON record format, as submitted to
     * CVE Services.
     *
     * @param advisoryReference the reference of the advisory
     * @return the JSON of the CVE record
     * @throws SecurityAdvisoryException if the advisory cannot be loaded, or if it's not ready for its CVE record (see
     *     {@link #getCveReadinessProblems(DocumentReference)})
     * @throws AccessDeniedException if the current user or the author of the calling script cannot view the advisory
     * @since 2.4.0
     */
    public String exportCveRecord(DocumentReference advisoryReference)
        throws SecurityAdvisoryException, AccessDeniedException
    {
        this.authorization.checkAccess(Right.VIEW, advisoryReference);
        SecurityAdvisory advisory = this.securityAdvisoriesManager.loadAdvisory(advisoryReference)
            .orElseThrow(() -> new SecurityAdvisoryException(
                String.format("The page [%s] does not hold any advisory.", advisoryReference)));
        return this.cveRecordExporter.export(advisory);
    }
}
