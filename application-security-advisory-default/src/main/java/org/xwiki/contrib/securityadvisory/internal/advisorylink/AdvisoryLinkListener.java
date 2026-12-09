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
import java.util.Objects;

import org.apache.commons.lang3.exception.ExceptionUtils;
import org.slf4j.Logger;
import org.xwiki.bridge.event.DocumentCreatingEvent;
import org.xwiki.bridge.event.DocumentUpdatingEvent;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.event.AdvisoryImportingEvent;
import org.xwiki.contrib.securityadvisory.internal.SecurityAdvisoryApplicationClassMandatoryDocumentInitializer;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.observation.ObservationContext;
import org.xwiki.observation.event.AbstractLocalEventListener;
import org.xwiki.observation.event.CancelableEvent;
import org.xwiki.observation.event.Event;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

/**
 * Refuse to save a security entry whose advisory link was set by hand to an advisory that another entry already holds:
 * the advisory would then be held by two entries, which would drift apart and be disclosed twice.
 * <p>
 * The check is only done when the advisory link changes, so that an entry holding the same advisory as another one
 * before this check existed can still be edited, to merge them. The imports are not concerned: the importer updates
 * the entry already holding the advisory, and only reports the duplicates it finds. Neither are the publications of
 * disclosed advisories, held by the original entry and by the published page.
 *
 * @version $Id$
 * @since 2.3.3
 */
@Component
@Singleton
@Named(AdvisoryLinkListener.NAME)
public class AdvisoryLinkListener extends AbstractLocalEventListener
{
    static final String NAME = "org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinkListener";

    @Inject
    private AdvisoryLinkChecker advisoryLinkChecker;

    @Inject
    private SecurityAdvisoryConfiguration configuration;

    @Inject
    private ObservationContext observationContext;

    @Inject
    private Logger logger;

    /**
     * Default constructor.
     */
    public AdvisoryLinkListener()
    {
        super(NAME, new DocumentCreatingEvent(), new DocumentUpdatingEvent());
    }

    @Override
    public void processLocalEvent(Event event, Object source, Object data)
    {
        if (source instanceof XWikiDocument document && isLinkSetByHand(document)) {
            String link = getAdvisoryLink(document);
            try {
                List<DocumentReference> duplicates =
                    this.advisoryLinkChecker.getDuplicates(document.getDocumentReference(), link);
                if (!duplicates.isEmpty()) {
                    ((CancelableEvent) event).cancel(String.format(
                        "The advisory [%s] is already held by %s: update that entry instead of creating another one.",
                        link, duplicates));
                }
            } catch (SecurityAdvisoryException e) {
                // Failing to look for duplicates must not prevent from editing the entry.
                this.logger.warn("Failed to look for the other entries holding the advisory [{}]: [{}].", link,
                    ExceptionUtils.getRootCauseMessage(e));
            }
        }
    }

    private boolean isLinkSetByHand(XWikiDocument document)
    {
        String link = getAdvisoryLink(document);
        return AdvisoryLinkChecker.isAdvisoryLink(link) && isLinkChanged(document, link)
            && !isImportOrPublication(document);
    }

    private static boolean isLinkChanged(XWikiDocument document, String link)
    {
        XWikiDocument previous = document.getOriginalDocument();
        return previous == null || previous.isNew() || !Objects.equals(link, getAdvisoryLink(previous));
    }

    private boolean isImportOrPublication(XWikiDocument document)
    {
        return this.observationContext.isIn(new AdvisoryImportingEvent())
            || Objects.equals(document.getDocumentReference().getLastSpaceReference(),
                this.configuration.getPublicDataSpace());
    }

    private static String getAdvisoryLink(XWikiDocument document)
    {
        BaseObject advisoryObject =
            document.getXObject(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
        return (advisoryObject != null) ? advisoryObject.getStringValue(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK) : null;
    }
}
