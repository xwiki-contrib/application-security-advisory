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

import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.tuple.Pair;
import org.slf4j.Logger;
import org.xwiki.bridge.event.DocumentCreatingEvent;
import org.xwiki.bridge.event.DocumentUpdatedEvent;
import org.xwiki.bridge.event.DocumentUpdatingEvent;
import org.xwiki.component.annotation.Component;
import org.xwiki.container.Container;
import org.xwiki.container.Request;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.event.AdvisoryImportingEvent;
import org.xwiki.contrib.securityadvisory.event.AdvisoryStateChangedEvent;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.observation.ObservationContext;
import org.xwiki.observation.ObservationManager;
import org.xwiki.observation.event.AbstractLocalEventListener;
import org.xwiki.observation.event.CancelableEvent;
import org.xwiki.observation.event.Event;
import org.xwiki.refactoring.event.DocumentRenamingEvent;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

/**
 * Disclose the advisories whose state is set to disclosed by hand, for example with the object editor or the REST
 * API, as the disclose button of the entry does: the advisory is published in the public data space by
 * {@link DisclosedAdvisoryPublisher}.
 * <p>
 * The save is refused if the advisory cannot be disclosed: it must be disclosable before the save, and the current user
 * must be allowed to publish it. It's then published once saved, which saves the entry again with a redirect to the
 * published page: that save, as the one of the published page, is recognized as a publication and left alone. Neither
 * are the imports concerned, which import the advisories already published on GitHub as disclosed, nor the renames of
 * entries, which create the new page while the old one still exists.
 * <p>
 * Setting the {@value #SKIP_PARAMETER} request parameter to {@code true} saves the disclosed state without publishing
 * the advisory, for example to fix the state of an advisory disclosed elsewhere.
 *
 * @version $Id$
 * @since 2.3.4
 */
@Component
@Singleton
@Named(ManualDisclosureListener.NAME)
public class ManualDisclosureListener extends AbstractLocalEventListener
{
    /**
     * Name of the request parameter which, set to {@code true}, saves the disclosed state without publishing the
     * advisory.
     */
    public static final String SKIP_PARAMETER = "skipDisclosurePublication";

    static final String NAME = "org.xwiki.contrib.securityadvisory.internal.ManualDisclosureListener";

    @Inject
    private DisclosedAdvisoryPublisher publisher;

    @Inject
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    @Inject
    private Container container;

    @Inject
    private ObservationContext observationContext;

    @Inject
    private ObservationManager observationManager;

    @Inject
    private Logger logger;

    /**
     * Default constructor.
     */
    public ManualDisclosureListener()
    {
        super(NAME, new DocumentCreatingEvent(), new DocumentUpdatingEvent(), new DocumentUpdatedEvent());
    }

    @Override
    public void processLocalEvent(Event event, Object source, Object data)
    {
        if (source instanceof XWikiDocument document && isDisclosedByHand(document)) {
            if (event instanceof DocumentUpdatedEvent) {
                publish(document.getDocumentReference());
            } else {
                checkDisclosure((CancelableEvent) event, document);
            }
        }
    }

    private void checkDisclosure(CancelableEvent event, XWikiDocument document)
    {
        String previousState = getState(document.getOriginalDocument());
        if (!StringUtils.equalsIgnoreCase(previousState, SecurityAdvisory.State.DISCLOSABLE.name())) {
            event.cancel(String.format(
                "The advisory [%s] cannot be disclosed from the state [%s]: only a disclosable advisory can be "
                    + "disclosed.", document.getDocumentReference(), previousState));
        } else {
            try {
                this.publisher.checkPublishable(document);
            } catch (SecurityAdvisoryException e) {
                event.cancel(e.getMessage());
            }
        }
    }

    private void publish(DocumentReference advisoryReference)
    {
        try {
            DocumentReference publicReference = this.publisher.publish(advisoryReference);
            this.securityAdvisoriesManager.loadAdvisory(publicReference).ifPresent(advisory ->
                this.observationManager.notify(new AdvisoryStateChangedEvent(), advisory,
                    Pair.of(SecurityAdvisory.State.DISCLOSABLE, SecurityAdvisory.State.DISCLOSED)));
        } catch (SecurityAdvisoryException e) {
            // The entry stays disclosed without being published: the publication of the disclosed advisories, from
            // the administration, publishes it.
            this.logger.error("Failed to publish the advisory [{}] disclosed by hand.", advisoryReference, e);
        }
    }

    private boolean isDisclosedByHand(XWikiDocument document)
    {
        return isSwitchedToDisclosed(document) && !isPublication(document) && !isImportOrRename()
            && !isPublicationSkipped();
    }

    private static boolean isSwitchedToDisclosed(XWikiDocument document)
    {
        String disclosed = SecurityAdvisory.State.DISCLOSED.name();
        return StringUtils.equalsIgnoreCase(getState(document), disclosed)
            && !StringUtils.equalsIgnoreCase(getState(document.getOriginalDocument()), disclosed);
    }

    private boolean isPublication(XWikiDocument document)
    {
        return this.publisher.isPublishedOriginal(document)
            || this.publisher.isInPublicDataSpace(document.getDocumentReference());
    }

    private boolean isImportOrRename()
    {
        return this.observationContext.isIn(new AdvisoryImportingEvent())
            || this.observationContext.isIn(new DocumentRenamingEvent());
    }

    private boolean isPublicationSkipped()
    {
        Request request = this.container.getRequest();
        return request != null && Boolean.parseBoolean(String.valueOf(request.getParameter(SKIP_PARAMETER)));
    }

    private static String getState(XWikiDocument document)
    {
        BaseObject advisoryObject = (document != null)
            ? document.getXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE)
            : null;
        return (advisoryObject != null)
            ? advisoryObject.getStringValue(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE)
            : null;
    }
}
