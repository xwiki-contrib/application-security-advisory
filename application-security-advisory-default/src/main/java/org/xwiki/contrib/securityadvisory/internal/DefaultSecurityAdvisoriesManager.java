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

import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Collectors;

import javax.inject.Inject;
import javax.inject.Named;
import javax.inject.Provider;
import javax.inject.Singleton;

import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.apache.commons.lang3.tuple.Pair;
import org.metaeffekt.core.security.cvss.CvssVector;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.rendering.markdown.commonmark12.internal.CommonMark12SyntaxProvider;
import org.xwiki.contrib.securityadvisory.AdvisoryReference;
import org.xwiki.contrib.securityadvisory.Credit;
import org.xwiki.contrib.securityadvisory.ExternalUser;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.VersionReleasedManager;
import org.xwiki.contrib.securityadvisory.Weakness;
import org.xwiki.contrib.securityadvisory.event.AdvisoryImportedEvent;
import org.xwiki.contrib.securityadvisory.event.AdvisoryImportingEvent;
import org.xwiki.contrib.securityadvisory.event.AdvisoryStateChangedEvent;
import org.xwiki.contrib.securityadvisory.event.EmbargoDateComputedEvent;
import org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinkChecker;
import org.xwiki.contrib.securityadvisory.internal.assignee.ExternalUserClassMandatoryDocumentInitializer;
import org.xwiki.contrib.securityadvisory.internal.assignee.ExternalUserMappingStore;
import org.xwiki.contrib.securityadvisory.internal.assignee.UserPropertyConverter;
import org.xwiki.model.document.DocumentAuthors;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.observation.ObservationManager;
import org.xwiki.query.Query;
import org.xwiki.query.QueryException;
import org.xwiki.query.QueryManager;
import org.xwiki.user.UserReference;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

/**
 * Component in charge of manipulating {@link SecurityAdvisory}.
 *
 * @version $Id$
 * @since 1.0
 */
@Component
@Singleton
@SuppressWarnings("checkstyle:ClassFanOutComplexity")
public class DefaultSecurityAdvisoriesManager implements SecurityAdvisoriesManager
{
    private static final String MISSING_OBJECT_EXCEPTION = "The holder document of the advisory does not contain "
        + "the proper xobject";
    private static final String READING_HOLDER_DOCUMENT_EXCEPTION = "Error when loading the holder document [%s]";
    private static final String ADVISORY_ACCESS_EXCEPTION = "Error while trying to access document holding the "
        + "advisory [%s]";

    @Inject
    private QueryManager queryManager;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private DocumentReferenceResolver<String> documentReferenceResolver;

    @Inject
    @Named("compactwiki")
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Inject
    private VersionReleasedManager versionReleasedManager;

    @Inject
    private ObservationManager observationManager;

    @Inject
    private ExternalUserMappingStore externalUserMappingStore;

    @Inject
    private UserPropertyConverter userPropertyConverter;

    @Inject
    private DisclosedAdvisoryPublisher disclosedAdvisoryPublisher;

    @Inject
    private AdvisoryLinkChecker advisoryLinkChecker;

    @Inject
    private Logger logger;

    private List<SecurityAdvisory> getAdvisoriesWithStatus(SecurityAdvisory.State status, boolean computeEmbargoDate)
        throws SecurityAdvisoryException
    {
        String statement = String.format("from doc.object(%s) as objAdv where objAdv.%s = :status",
            this.entityReferenceSerializer
                .serialize(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE),
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE);

        if (computeEmbargoDate) {
            statement += String.format(" and objAdv.%s = 1",
                SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_COMPUTE_EMBARGO_DATE);
        }

        try {
            Query query = this.queryManager.createQuery(statement, Query.XWQL)
                .bindValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE, status.name());
            List<SecurityAdvisory> results = new ArrayList<>();
            for (Object reference : query.execute()) {
                DocumentReference documentReference = this.documentReferenceResolver.resolve(String.valueOf(reference));
                this.loadActiveAdvisory(documentReference).ifPresent(results::add);
            }
            return results;
        } catch (QueryException e) {
            throw new SecurityAdvisoryException("Error when retrieving advisories", e);
        }
    }

    @Override
    public Optional<SecurityAdvisory> loadAdvisory(DocumentReference documentReference)
        throws SecurityAdvisoryException
    {
        XWikiContext context = this.contextProvider.get();
        Optional<SecurityAdvisory> result = Optional.empty();
        try {
            XWikiDocument document = context.getWiki().getDocument(documentReference, context);
            BaseObject xObject = document.getXObject(
                SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
            if (xObject != null) {
                SecurityAdvisory advisory = new SecurityAdvisory(documentReference);
                advisory
                    .setEmbargoDate(
                        xObject.getDateValue(
                            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_EMBARGO_DATE))
                    .setComputeEmbargoDate(xObject.getIntValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_COMPUTE_EMBARGO_DATE) == 1)
                    .setState(SecurityAdvisory.State.valueOf(
                        xObject.getStringValue(
                            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE).toUpperCase()))
                    .setCveId(xObject.getStringValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CVE_ID))
                    .setAdvisoryLink(
                        xObject.getStringValue(
                            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK))
                    .setProduct(xObject.getStringValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_PRODUCT))
                    .setSeverity(xObject.getStringValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CVSS))
                    .setTitle(document.getTitle())
                    .setContent(document.getContent())
                    .setCveDescription(xObject.getLargeStringValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CVE_DESCRIPTION))
                    .setSourceRepository(xObject.getStringValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_SOURCE_REPOSITORY))
                    .setWorkaround(xObject.getLargeStringValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_WORKAROUND))
                    .setSolution(xObject.getLargeStringValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_SOLUTION))
                    .setConfiguration(xObject.getLargeStringValue(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CONFIGURATION))
                    .setWeaknesses(readWeaknesses(document))
                    .setCredits(readCredits(document))
                    .setReferences(readReferences(document))
                    .setAuthor(document.getAuthors().getEffectiveMetadataAuthor())
                    .setAssignee(this.userPropertyConverter.resolve(
                        xObject.getLargeStringValue(
                            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ASSIGNEE),
                        documentReference).orElse(null))
                    .setExternalUsers(readExternalUsers(document));
                setImpactedPackages(document, advisory);
                result = Optional.of(advisory);
            }
        } catch (XWikiException e) {
            throw new SecurityAdvisoryException(
                String.format(ADVISORY_ACCESS_EXCEPTION, documentReference), e);
        }
        return result;
    }

    /**
     * Load the advisory held by the given document, unless the document is an original advisory page that has been
     * published in the public data space: the published page is then the one to use.
     *
     * @param documentReference the document where the advisory is located
     * @return an advisory instance or {@link Optional#empty()} if no advisory can be found or if it's been published
     * @throws SecurityAdvisoryException in case of problem for loading the document
     */
    private Optional<SecurityAdvisory> loadActiveAdvisory(DocumentReference documentReference)
        throws SecurityAdvisoryException
    {
        XWikiContext context = this.contextProvider.get();
        try {
            if (this.disclosedAdvisoryPublisher.isPublishedOriginal(
                context.getWiki().getDocument(documentReference, context))) {
                return Optional.empty();
            }
        } catch (XWikiException e) {
            throw new SecurityAdvisoryException(String.format(ADVISORY_ACCESS_EXCEPTION, documentReference), e);
        }
        return loadAdvisory(documentReference);
    }

    /**
     * Check that the new state is reachable from the current state.
     * This method basically defines the automaton of states we allow.
     *
     * @param currentStatus the current status of the advisory.
     * @param nextStatus the next requested status.
     * @return {@code true} if the transition is allowed.
     */
    private boolean isStatusUpdateAuthorized(SecurityAdvisory.State currentStatus, SecurityAdvisory.State nextStatus)
    {
        boolean result;

        // We allow any advisory to be discarded, except if it was already disclosed.
        if (nextStatus == SecurityAdvisory.State.DISCARDED) {
            result = (currentStatus != SecurityAdvisory.State.DISCLOSED);
        } else {
            // The normal cycle is:
            // Draft -> Completed -> Announced -> Disclosable -> Disclosed
            // However we allow to rollback from complete to draft, and from disclosable to announced.
            switch (currentStatus) {
                case DRAFT:
                    result = nextStatus == SecurityAdvisory.State.COMPLETED;
                    break;

                case COMPLETED:
                    result =
                        (nextStatus == SecurityAdvisory.State.DRAFT
                            || nextStatus == SecurityAdvisory.State.ANNOUNCED);
                    break;

                case ANNOUNCED:
                    result = (nextStatus == SecurityAdvisory.State.DISCLOSABLE);
                    break;

                case DISCLOSABLE:
                    result =
                        nextStatus == SecurityAdvisory.State.ANNOUNCED
                            || nextStatus == SecurityAdvisory.State.DISCLOSED;
                    break;

                default:
                    result = false;
            }
        }
        return result;
    }

    @Override
    public void setStatus(SecurityAdvisory advisory, SecurityAdvisory.State state) throws SecurityAdvisoryException
    {
        SecurityAdvisory.State previousState = advisory.getState();
        if (!isStatusUpdateAuthorized(previousState, state)) {
            throw new SecurityAdvisoryException(
                String.format("The status [%s] cannot be set from current status [%s].", state, previousState));
        }

        if (state == SecurityAdvisory.State.DISCLOSED) {
            // Disclosing an advisory publishes it in the public data space, which also saves its new state.
            DocumentReference publicReference =
                this.disclosedAdvisoryPublisher.publish(advisory.getHolderReference());
            this.observationManager.notify(new AdvisoryStateChangedEvent(),
                loadAdvisory(publicReference).orElse(advisory), Pair.of(previousState, state));
            return;
        }

        XWikiContext context = this.contextProvider.get();
        try {
            XWikiDocument advisoryDoc = context.getWiki().getDocument(advisory.getHolderReference(), context).clone();
            BaseObject xObject =
                advisoryDoc.getXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
            if  (xObject != null) {
                xObject.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE,
                    state.name());
                context.getWiki().saveDocument(advisoryDoc, "Switch to status " + state, true, context);
                this.observationManager.notify(new AdvisoryStateChangedEvent(), advisory,
                    Pair.of(previousState, state));
            } else {
                throw new SecurityAdvisoryException(MISSING_OBJECT_EXCEPTION);
            }
        } catch (XWikiException e) {
            throw new SecurityAdvisoryException(
                String.format("Error while loading the advisory document [%s]", advisory.getHolderReference()), e);
        }
    }

    private void setImpactedPackages(XWikiDocument document, SecurityAdvisory advisory)
    {
        List<BaseObject> impactedPackagesObjects =
            document.getXObjects(ImpactedPackageClassMandatoryDocumentInitializer.CLASS_REFERENCE);
        List<ImpactedPackage> advisoryImpactedPackages = new ArrayList<>();

        for (BaseObject impactedPackagesObject : impactedPackagesObjects) {
            if (impactedPackagesObject != null) {
                advisoryImpactedPackages.add(readImpactedPackageObject(impactedPackagesObject));
            }
        }
        advisory.setVulnerablePackages(advisoryImpactedPackages);
    }

    private void saveEmbargoDate(SecurityAdvisory securityAdvisory) throws SecurityAdvisoryException
    {
        XWikiContext context = this.contextProvider.get();
        DocumentReference holderReference = securityAdvisory.getHolderReference();
        try {
            XWikiDocument document = context.getWiki().getDocument(holderReference, context).clone();
            BaseObject xObject = document.getXObject(
                SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
            if (xObject != null) {
                xObject.setDateValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_EMBARGO_DATE,
                    securityAdvisory.getEmbargoDate());
                context.getWiki().saveDocument(document, "Set embargo date", context);
            } else {
                throw new SecurityAdvisoryException(MISSING_OBJECT_EXCEPTION);
            }
        } catch (XWikiException e) {
            throw new SecurityAdvisoryException(String.format(READING_HOLDER_DOCUMENT_EXCEPTION, holderReference), e);
        }
    }

    /**
     * Retrieve all advisories that should be disclosable but are not yet: i.e. all advisories announced for which the
     * embargo date is over.
     * @return the list of disclosable advisories
     * @throws SecurityAdvisoryException in case of problem to retrieve the advisories
     */
    private List<SecurityAdvisory> getDisclosableAdvisories() throws SecurityAdvisoryException
    {
        return getAdvisoriesWithStatus(SecurityAdvisory.State.ANNOUNCED, false)
            .stream()
            .filter(SecurityAdvisory::isDisclosable)
            .collect(Collectors.toList());
    }

    @Override
    public void computeDisclosable() throws SecurityAdvisoryException
    {
        List<SecurityAdvisory> disclosableAdvisories = this.getDisclosableAdvisories();
        for (SecurityAdvisory disclosableAdvisory : disclosableAdvisories) {
            this.setStatus(disclosableAdvisory, SecurityAdvisory.State.DISCLOSABLE);
        }
    }

    @Override
    public void computeEmbargoDates() throws SecurityAdvisoryException
    {
        List<SecurityAdvisory> advisories = this.getAdvisoriesWithStatus(SecurityAdvisory.State.ANNOUNCED, true);
        for (SecurityAdvisory advisory : advisories) {
            if (this.versionReleasedManager.updateReleasedVersions(advisory)) {
                this.writeAdvisoryImpactedPackagesReleaseInformation(advisory);
            }
            Optional<Date> embargoDate = this.versionReleasedManager.getEmbargoDate(advisory);
            if (embargoDate.isPresent()
                && (advisory.getEmbargoDate() == null
                || (!embargoDate.get().equals(advisory.getEmbargoDate())))) {
                advisory.setEmbargoDate(embargoDate.get());
                this.saveEmbargoDate(advisory);
                this.observationManager.notify(new EmbargoDateComputedEvent(), advisory, embargoDate);
            }
        }
    }

    @Override
    public void computeSeverityScore(SecurityAdvisory securityAdvisory) throws SecurityAdvisoryException
    {
        if (securityAdvisory.getCvssScore() == -1) {
            CvssVector cvssVector = CvssVector.parseVector(securityAdvisory.getSeverity());
            if (cvssVector != null) {
                securityAdvisory.setCvssScore(cvssVector.getBaseScore());
                XWikiContext context = this.contextProvider.get();
                DocumentReference holderReference = securityAdvisory.getHolderReference();
                try {
                    XWikiDocument document = context.getWiki().getDocument(holderReference, context).clone();
                    BaseObject xObject = document.getXObject(
                        SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
                    if (xObject != null) {
                        xObject.setDoubleValue(
                            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CVSS_SCORE,
                            securityAdvisory.getCvssScore());
                        context.getWiki().saveDocument(document, "Set CVSS Score", context);
                    } else {
                        throw new SecurityAdvisoryException(MISSING_OBJECT_EXCEPTION);
                    }
                } catch (XWikiException e) {
                    throw new SecurityAdvisoryException(
                        String.format(READING_HOLDER_DOCUMENT_EXCEPTION, holderReference), e);
                }
            }
        }
    }

    @Override
    public void writeAdvisory(SecurityAdvisory securityAdvisory) throws SecurityAdvisoryException
    {
        XWikiContext context = this.contextProvider.get();
        try {
            XWikiDocument storedDocument =
                context.getWiki().getDocument(securityAdvisory.getHolderReference(), context);
            XWikiDocument document = storedDocument.clone();
            BaseObject object = document.getXObject(
                SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
            boolean preventOverride = false;
            boolean newObject = object == null;

            if (newObject) {
                object = document.newXObject(
                    SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE,
                    context);
            } else {
                preventOverride = object.getIntValue(
                    SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.PREVENT_OVERRIDE, 0) == 1;
            }
            if (preventOverride) {
                logger.info("Data from advisory [{}] won't be imported as the existing advisory prevents overriding.",
                    securityAdvisory.getAdvisoryLink());
                return;
            }

            if (document.isNew()) {
                warnAboutLikelyDuplicates(securityAdvisory);
            }
            document.setSyntax(CommonMark12SyntaxProvider.MARKDOWN_COMMON_1_2);
            document.setEnforceRequiredRights(true);
            document.setTitle(securityAdvisory.getTitle());
            setAuthors(document, securityAdvisory.getAuthor());
            document.setContent(securityAdvisory.getContent());
            setObjectValues(securityAdvisory, object, newObject);

            writeVulnerablePackages(document, securityAdvisory.getVulnerablePackages());
            writeWeaknesses(document, securityAdvisory.getWeaknesses());
            writeCredits(document, securityAdvisory.getCredits());
            writeExternalUsersAndAssignee(document, object, securityAdvisory);
            // The advisory is imported again each time it's updated in the external system, even when the update
            // doesn't concern the imported data: saving it then would only create an empty revision.
            if (document.isNew() || !document.equalsData(storedDocument)
                || !document.getAuthors().equals(storedDocument.getAuthors()))
            {
                // Tell the listeners that the document is saved by an import, e.g. so that it's not assigned to its
                // creator.
                this.observationManager.notify(new AdvisoryImportingEvent(), securityAdvisory, context);
                try {
                    context.getWiki().saveDocument(document, "Import data", context);
                } finally {
                    this.observationManager.notify(new AdvisoryImportedEvent(), securityAdvisory, context);
                }
            }
        } catch (XWikiException e) {
            throw new SecurityAdvisoryException(
                String.format(ADVISORY_ACCESS_EXCEPTION,
                    securityAdvisory.getHolderReference()), e);
        }
    }

    private static void setAuthors(XWikiDocument document, UserReference author)
    {
        DocumentAuthors authors = document.getAuthors();
        authors.setContentAuthor(author);
        authors.setEffectiveMetadataAuthor(author);
        authors.setOriginalMetadataAuthor(author);
        if (document.isNew()) {
            authors.setCreator(author);
        }
    }

    /**
     * The entries whose advisory link is wrong cannot be matched with their advisory: warn when one of them might hold
     * the advisory imported in a new entry, so that an administrator can merge them. The likely duplicates are only
     * reported: failing to look for them must not stop the import.
     */
    private void warnAboutLikelyDuplicates(SecurityAdvisory securityAdvisory)
    {
        try {
            List<DocumentReference> likelyDuplicates = this.advisoryLinkChecker.getLikelyDuplicates(
                securityAdvisory.getHolderReference(), securityAdvisory.getTitle(), securityAdvisory.getAdvisoryLink());
            if (!likelyDuplicates.isEmpty()) {
                this.logger.warn("The advisory [{}] is imported in the new entry [{}], but it might already be held by "
                    + "{}, whose advisory link doesn't identify it: they should be merged.",
                    securityAdvisory.getAdvisoryLink(), securityAdvisory.getHolderReference(), likelyDuplicates);
            }
        } catch (SecurityAdvisoryException e) {
            this.logger.warn("Failed to look for the entries that might already hold the advisory [{}]: [{}].",
                securityAdvisory.getAdvisoryLink(), ExceptionUtils.getRootCauseMessage(e));
        }
    }

    @Override
    public boolean writeAdvisoryExternalUsers(SecurityAdvisory securityAdvisory) throws SecurityAdvisoryException
    {
        XWikiContext context = this.contextProvider.get();
        DocumentReference holderReference = securityAdvisory.getHolderReference();
        try {
            XWikiDocument document = context.getWiki().getDocument(holderReference, context).clone();
            BaseObject object =
                document.getXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
            if (object == null) {
                throw new SecurityAdvisoryException(MISSING_OBJECT_EXCEPTION);
            }
            if (!writeExternalUsersAndAssignee(document, object, securityAdvisory)) {
                return false;
            }
            // XWiki#saveDocument doesn't change the authors of the page, so the rights the content and the objects
            // are evaluated with stay the same.
            context.getWiki().saveDocument(document, "Import the external users", true, context);
            return true;
        } catch (XWikiException e) {
            throw new SecurityAdvisoryException(String.format(ADVISORY_ACCESS_EXCEPTION, holderReference), e);
        }
    }

    /**
     * @return {@code true} if the external users or the assignee of the document changed
     */
    private boolean writeExternalUsersAndAssignee(XWikiDocument document, BaseObject object,
        SecurityAdvisory securityAdvisory) throws XWikiException, SecurityAdvisoryException
    {
        boolean changed = writeExternalUsers(document, securityAdvisory.getExternalUsers());
        // Make the external users known, so that administrators can map them before an advisory needs them.
        for (ExternalUser externalUser : securityAdvisory.getExternalUsers()) {
            this.externalUserMappingStore.register(externalUser);
        }
        return writeAssignee(document, object, securityAdvisory) || changed;
    }

    /**
     * Read the external users of the advisory, ordered by priority, i.e. by xobject number.
     *
     * @param document the document holding the advisory
     * @return the external users of the advisory
     */
    private List<ExternalUser> readExternalUsers(XWikiDocument document)
    {
        return document.getXObjects(ExternalUserClassMandatoryDocumentInitializer.CLASS_REFERENCE).stream()
            .filter(Objects::nonNull)
            .map(externalUserObject -> new ExternalUser(
                externalUserObject.getStringValue(ExternalUserClassMandatoryDocumentInitializer.HINT),
                externalUserObject.getStringValue(ExternalUserClassMandatoryDocumentInitializer.EXTERNAL_ID),
                externalUserObject.getStringValue(ExternalUserClassMandatoryDocumentInitializer.LOGIN)))
            .toList();
    }

    private boolean writeExternalUsers(XWikiDocument document, List<ExternalUser> externalUsers)
        throws XWikiException
    {
        if (externalUsers.equals(readExternalUsers(document))) {
            return false;
        }
        document.removeXObjects(ExternalUserClassMandatoryDocumentInitializer.CLASS_REFERENCE);
        XWikiContext context = this.contextProvider.get();
        for (ExternalUser externalUser : externalUsers) {
            BaseObject externalUserObject =
                document.newXObject(ExternalUserClassMandatoryDocumentInitializer.CLASS_REFERENCE, context);
            externalUserObject.setStringValue(ExternalUserClassMandatoryDocumentInitializer.HINT,
                externalUser.hint());
            externalUserObject.setStringValue(ExternalUserClassMandatoryDocumentInitializer.EXTERNAL_ID,
                externalUser.id());
            externalUserObject.setStringValue(ExternalUserClassMandatoryDocumentInitializer.LOGIN,
                externalUser.login());
        }
        return true;
    }

    /**
     * Set the assignee of the advisory only if it doesn't have one yet: the assignee might have been changed by hand
     * since the previous import, and an import must not revert that change. The assignee is the one of the given
     * advisory if any, or else the XWiki user mapped to its first external user having a mapping.
     *
     * @return {@code true} if the assignee has been set
     */
    private boolean writeAssignee(XWikiDocument document, BaseObject object, SecurityAdvisory securityAdvisory)
        throws SecurityAdvisoryException
    {
        if (StringUtils.isNotBlank(
            object.getLargeStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ASSIGNEE)))
        {
            return false;
        }
        UserReference assignee = securityAdvisory.getAssignee();
        if (assignee == null) {
            assignee = this.externalUserMappingStore.resolveAssignee(securityAdvisory.getExternalUsers()).orElse(null);
        }
        String serializedAssignee = (assignee != null)
            ? this.userPropertyConverter.serialize(assignee, document.getDocumentReference()) : null;
        if (serializedAssignee == null) {
            return false;
        }
        object.setLargeStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ASSIGNEE,
            serializedAssignee);
        return true;
    }

    @Override
    public void writeAdvisoryImpactedPackagesReleaseInformation(SecurityAdvisory securityAdvisory)
        throws SecurityAdvisoryException
    {
        XWikiContext context = this.contextProvider.get();
        XWikiDocument document = null;
        try {
            document = context.getWiki().getDocument(securityAdvisory.getHolderReference(), context);
            document = document.clone();
            writeVulnerablePackages(document, securityAdvisory.getVulnerablePackages());
            context.getWiki().saveDocument(document, "Update impacted package information", true, context);
        } catch (XWikiException e) {
            throw new SecurityAdvisoryException(
                String.format(ADVISORY_ACCESS_EXCEPTION, securityAdvisory.getHolderReference()), e);
        }
    }

    /**
     * Set the advisory values in the given object. The embargo date computation flag is only set in a new object:
     * the flag is switched off when the embargo date is set by hand, and an import must not switch it back on or
     * the embargo date set by hand would be overwritten by the computed one.
     *
     * @param securityAdvisory the advisory to write
     * @param object the object holding the advisory
     * @param newObject {@code true} if the object has just been created
     */
    private static void setObjectValues(SecurityAdvisory securityAdvisory, BaseObject object, boolean newObject)
    {
        object.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK,
            securityAdvisory.getAdvisoryLink());
        object.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CVSS,
            securityAdvisory.getSeverity());
        object.setDoubleValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CVSS_SCORE,
            securityAdvisory.getCvssScore());
        object.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_PRODUCT,
            securityAdvisory.getProduct());
        object.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_CVE_ID,
            securityAdvisory.getCveId());
        // An importer that doesn't know the source repository keeps the one entered by hand.
        if (securityAdvisory.getSourceRepository() != null) {
            object.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_SOURCE_REPOSITORY,
                securityAdvisory.getSourceRepository());
        }
        if (newObject) {
            object.setIntValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_COMPUTE_EMBARGO_DATE,
                securityAdvisory.isComputeEmbargoDate() ? 1 : 0);
        }
        object.setIntValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.PREVENT_OVERRIDE, 0);

        if (StringUtils.isBlank(object.getStringValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE)))
        {
            object.setStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE,
                securityAdvisory.getState().name());
        }
    }

    @Override
    public Optional<SecurityAdvisory> findExistingAdvisory(String externalAdvisoryURL) throws SecurityAdvisoryException
    {
        String statement = String.format("from doc.object(%s) as objAdv where objAdv.%s = :advisoryUrl",
            this.entityReferenceSerializer
                .serialize(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE),
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK);

        Optional<SecurityAdvisory> result = Optional.empty();
        try {
            // Once published, the advisory is held by two documents: the original and the published one. The query
            // is thus not limited to a single result, so that the original can be ignored.
            Query query = this.queryManager.createQuery(statement, Query.XWQL)
                .bindValue("advisoryUrl", externalAdvisoryURL);
            List<String> references = query.execute();
            if (references != null) {
                for (String reference : references) {
                    result = loadActiveAdvisory(this.documentReferenceResolver.resolve(reference));
                    if (result.isPresent()) {
                        break;
                    }
                }
            }
        } catch (QueryException e) {
            throw new SecurityAdvisoryException(
                String.format("Error when searching advisory with URL [%s]", externalAdvisoryURL), e);
        }
        if (result.isEmpty()) {
            result = findExistingAdvisoryByGhsaId(externalAdvisoryURL);
        }
        if (result.isPresent()) {
            warnAboutDuplicates(result.get().getHolderReference(), externalAdvisoryURL);
        }
        return result;
    }

    /**
     * The duplicates are only reported: failing to look for them must not stop the import.
     */
    private void warnAboutDuplicates(DocumentReference holderReference, String externalAdvisoryURL)
    {
        try {
            List<DocumentReference> duplicates =
                this.advisoryLinkChecker.getDuplicates(holderReference, externalAdvisoryURL);
            if (!duplicates.isEmpty()) {
                this.logger.warn("The advisory [{}] imported in [{}] is also held by {}: they should be merged.",
                    externalAdvisoryURL, holderReference, duplicates);
            }
        } catch (SecurityAdvisoryException e) {
            this.logger.warn("Failed to look for the other entries holding the advisory [{}]: [{}].",
                externalAdvisoryURL, ExceptionUtils.getRootCauseMessage(e));
        }
    }

    /**
     * Look for an entry holding the advisory under another link, e.g. a link written by hand with a trailing slash, or
     * a page named after the GHSA identifier whose link is wrong. That entry is updated by the import instead of
     * creating a second entry for the same advisory, and its link is then replaced by the one of the advisory.
     */
    private Optional<SecurityAdvisory> findExistingAdvisoryByGhsaId(String externalAdvisoryURL)
        throws SecurityAdvisoryException
    {
        Optional<String> ghsaId = AdvisoryLinkChecker.getGhsaId(externalAdvisoryURL);
        if (ghsaId.isEmpty()) {
            return Optional.empty();
        }
        List<DocumentReference> entries = this.advisoryLinkChecker.getEntries(ghsaId.get());
        Optional<SecurityAdvisory> result = Optional.empty();
        for (DocumentReference entry : entries) {
            result = loadActiveAdvisory(entry);
            if (result.isPresent()) {
                break;
            }
        }
        result.ifPresent(advisory -> this.logger.warn(
            "The advisory [{}] is imported in [{}], whose advisory link [{}] doesn't match it exactly.",
            externalAdvisoryURL, advisory.getHolderReference(), advisory.getAdvisoryLink()));
        return result;
    }

    private void writeVulnerablePackages(XWikiDocument document, List<ImpactedPackage> vulnerablePackages)
        throws XWikiException
    {
        List<BaseObject> existingImpactedPackagesObjects =
            document.getXObjects(ImpactedPackageClassMandatoryDocumentInitializer.CLASS_REFERENCE);
        List<ImpactedPackage> mutatedVulnerablePackages = new ArrayList<>(vulnerablePackages);

        for (BaseObject existingImpactedPackagesObject : existingImpactedPackagesObjects) {
            if (existingImpactedPackagesObject != null) {
                mutatedVulnerablePackages.remove(readImpactedPackageObject(existingImpactedPackagesObject));
            }
        }
        if (!mutatedVulnerablePackages.isEmpty()) {
            // if at least one vulnerable packages needs to be written, then we rewrite all of them:
            // the reason is that we cannot easily identify if a package was previously partially written,
            // and the risk is to remains with those partial objects in the document. So it's easier to remove them all
            // and rewrite them all when one changed.

            document.removeXObjects(ImpactedPackageClassMandatoryDocumentInitializer.CLASS_REFERENCE);
            XWikiContext context = contextProvider.get();
            for (ImpactedPackage vulnerablePackage : vulnerablePackages) {
                BaseObject impactedPackageObject =
                    document.newXObject(ImpactedPackageClassMandatoryDocumentInitializer.CLASS_REFERENCE, context);
                impactedPackageObject.setStringValue(ImpactedPackageClassMandatoryDocumentInitializer.ECOSYSTEM,
                    vulnerablePackage.ecosystem());
                impactedPackageObject.setStringValue(ImpactedPackageClassMandatoryDocumentInitializer.PACKAGE_ID,
                    vulnerablePackage.packageName());
                impactedPackageObject.setStringListValue(
                    ImpactedPackageClassMandatoryDocumentInitializer.VULNERABLE_VERSION_RANGE,
                    vulnerablePackage.affectedVersionsRanges());
                impactedPackageObject.setStringListValue(
                    ImpactedPackageClassMandatoryDocumentInitializer.PATCHED_VERSIONS,
                    vulnerablePackage.patchedVersions());
                impactedPackageObject.setStringListValue(
                    ImpactedPackageClassMandatoryDocumentInitializer.RELEASED_VERSIONS,
                    vulnerablePackage.releasedVersions());
                if (vulnerablePackage.dateOfLatestRelease().isPresent()) {
                    impactedPackageObject.setDateValue(
                        ImpactedPackageClassMandatoryDocumentInitializer.LATEST_RELEASED_DATE,
                        vulnerablePackage.dateOfLatestRelease().get()
                    );
                }
            }
        }
    }

    private ImpactedPackage readImpactedPackageObject(BaseObject impactedPackagesObject)
    {
        String packageId =
            impactedPackagesObject.getStringValue(ImpactedPackageClassMandatoryDocumentInitializer.PACKAGE_ID);
        List<String> vulnerableRanges = impactedPackagesObject.getListValue(
            ImpactedPackageClassMandatoryDocumentInitializer.VULNERABLE_VERSION_RANGE);
        List<String> patchedVersions = impactedPackagesObject.getListValue(
            ImpactedPackageClassMandatoryDocumentInitializer.PATCHED_VERSIONS);
        List<String> releasedVersions = impactedPackagesObject.getListValue(
            ImpactedPackageClassMandatoryDocumentInitializer.RELEASED_VERSIONS);
        String ecosystem =
            impactedPackagesObject.getStringValue(ImpactedPackageClassMandatoryDocumentInitializer.ECOSYSTEM);
        Date latestReleasedDate =
            impactedPackagesObject.getDateValue(ImpactedPackageClassMandatoryDocumentInitializer.LATEST_RELEASED_DATE);
        Optional<Date> optionalDate = (latestReleasedDate != null) ? Optional.of(latestReleasedDate) : Optional.empty();
        return new ImpactedPackage(ecosystem, packageId, vulnerableRanges, patchedVersions, releasedVersions,
            optionalDate);
    }

    private List<Weakness> readWeaknesses(XWikiDocument document)
    {
        return document.getXObjects(WeaknessClassMandatoryDocumentInitializer.CLASS_REFERENCE).stream()
            .filter(Objects::nonNull)
            .map(object -> new Weakness(object.getStringValue(WeaknessClassMandatoryDocumentInitializer.CWE_ID),
                object.getStringValue(WeaknessClassMandatoryDocumentInitializer.NAME)))
            .toList();
    }

    private List<Credit> readCredits(XWikiDocument document)
    {
        return document.getXObjects(CreditClassMandatoryDocumentInitializer.CLASS_REFERENCE).stream()
            .filter(Objects::nonNull)
            .map(object -> new Credit(object.getStringValue(CreditClassMandatoryDocumentInitializer.NAME),
                object.getStringValue(CreditClassMandatoryDocumentInitializer.TYPE)))
            .toList();
    }

    private List<AdvisoryReference> readReferences(XWikiDocument document)
    {
        List<AdvisoryReference> references = new ArrayList<>();
        for (BaseObject object : document.getXObjects(ReferenceClassMandatoryDocumentInitializer.CLASS_REFERENCE)) {
            if (object != null) {
                String kind = object.getStringValue(ReferenceClassMandatoryDocumentInitializer.KIND);
                references.add(new AdvisoryReference(
                    StringUtils.isBlank(kind) ? AdvisoryReference.Kind.CUSTOM
                        : AdvisoryReference.Kind.valueOf(kind.toUpperCase(Locale.ROOT)),
                    object.getStringValue(ReferenceClassMandatoryDocumentInitializer.URL),
                    object.getStringValue(ReferenceClassMandatoryDocumentInitializer.NAME)));
            }
        }
        return references;
    }

    /**
     * Replace the weaknesses of the document by the imported ones, unless they're the same.
     */
    private void writeWeaknesses(XWikiDocument document, List<Weakness> weaknesses) throws XWikiException
    {
        if (weaknesses.equals(readWeaknesses(document))) {
            return;
        }
        document.removeXObjects(WeaknessClassMandatoryDocumentInitializer.CLASS_REFERENCE);
        XWikiContext context = this.contextProvider.get();
        for (Weakness weakness : weaknesses) {
            BaseObject object =
                document.newXObject(WeaknessClassMandatoryDocumentInitializer.CLASS_REFERENCE, context);
            object.setStringValue(WeaknessClassMandatoryDocumentInitializer.CWE_ID, weakness.id());
            object.setStringValue(WeaknessClassMandatoryDocumentInitializer.NAME, weakness.name());
        }
    }

    /**
     * Replace the credits of the document by the imported ones, unless they're the same.
     */
    private void writeCredits(XWikiDocument document, List<Credit> credits) throws XWikiException
    {
        if (credits.equals(readCredits(document))) {
            return;
        }
        document.removeXObjects(CreditClassMandatoryDocumentInitializer.CLASS_REFERENCE);
        XWikiContext context = this.contextProvider.get();
        for (Credit credit : credits) {
            BaseObject object = document.newXObject(CreditClassMandatoryDocumentInitializer.CLASS_REFERENCE, context);
            object.setStringValue(CreditClassMandatoryDocumentInitializer.NAME, credit.name());
            object.setStringValue(CreditClassMandatoryDocumentInitializer.TYPE, credit.type());
        }
    }
}
