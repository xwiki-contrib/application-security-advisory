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

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.AdvisoryImporter;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.VersionReleasedManager;
import org.xwiki.model.reference.DocumentReference;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;

/**
 * Import a single advisory from its external system, and save it with the release information of its patched
 * versions.
 *
 * @version $Id$
 * @since 2.3.4
 */
@Component(roles = AdvisoryImportSaver.class)
@Singleton
public class AdvisoryImportSaver
{
    @Inject
    private AdvisoryImporter advisoryImporter;

    @Inject
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    @Inject
    private VersionReleasedManager versionReleasedManager;

    /**
     * Import the given advisory and save it in the entry holding it, which is created if there's none.
     *
     * @param externalAdvisoryUrl the URL of the advisory in its external system
     * @return the reference of the entry holding the advisory
     * @throws SecurityAdvisoryException in case of problem to import or to save the advisory
     */
    public DocumentReference importAndSave(String externalAdvisoryUrl) throws SecurityAdvisoryException
    {
        SecurityAdvisory securityAdvisory = this.advisoryImporter.importAdvisory(externalAdvisoryUrl);
        this.securityAdvisoriesManager.writeAdvisory(securityAdvisory);
        if (this.versionReleasedManager.updateReleasedVersions(securityAdvisory)) {
            this.securityAdvisoriesManager.writeAdvisoryImpactedPackagesReleaseInformation(securityAdvisory);
        }
        return securityAdvisory.getHolderReference();
    }
}
