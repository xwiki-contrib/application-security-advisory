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
package org.xwiki.contrib.securityadvisory.internal.reimport;

import java.util.List;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.internal.AdvisoryImportSaver;
import org.xwiki.contrib.securityadvisory.internal.advisorylink.AdvisoryLinkChecker;
import org.xwiki.job.AbstractJob;
import org.xwiki.job.DefaultJobStatus;
import org.xwiki.job.GroupedJob;
import org.xwiki.job.JobGroupPath;
import org.xwiki.model.reference.DocumentReference;

import jakarta.inject.Inject;
import jakarta.inject.Named;

/**
 * Job importing again all the advisories that the importer still updates, to get their latest data, including the data
 * of their CVE record that the advisories imported before version 2.3.4 lack. The entries preventing the override of
 * their data are left unchanged, as by any import.
 *
 * @version $Id$
 * @since 2.3.4
 */
@Component
@Named(AdvisoriesReimportJob.JOBTYPE)
public class AdvisoriesReimportJob
    extends AbstractJob<AdvisoriesReimportRequest, DefaultJobStatus<AdvisoriesReimportRequest>> implements GroupedJob
{
    /**
     * The type of the job.
     */
    public static final String JOBTYPE = "securityadvisory.advisoriesreimport";

    private static final JobGroupPath GROUP_PATH = new JobGroupPath(List.of("securityadvisory", "advisoriesreimport"));

    @Inject
    private AdvisoryLinkChecker advisoryLinkChecker;

    @Inject
    private AdvisoryImportSaver advisoryImportSaver;

    @Override
    public String getType()
    {
        return JOBTYPE;
    }

    @Override
    public JobGroupPath getGroupPath()
    {
        return GROUP_PATH;
    }

    @Override
    protected void runInternal() throws Exception
    {
        List<String> advisoryLinks = this.advisoryLinkChecker.getImportedAdvisoryLinks();
        this.progressManager.pushLevelProgress(advisoryLinks.size(), this);

        int imported = 0;
        try {
            for (String advisoryLink : advisoryLinks) {
                this.progressManager.startStep(this);
                try {
                    DocumentReference entry = this.advisoryImportSaver.importAndSave(advisoryLink);
                    this.logger.info("Imported the advisory [{}] again in [{}].", advisoryLink, entry);
                    imported++;
                } catch (SecurityAdvisoryException e) {
                    // A failure to import an advisory must not prevent the import of the others.
                    this.logger.error("Failed to import the advisory [{}] again.", advisoryLink, e);
                }
                this.progressManager.endStep(this);
            }
        } finally {
            this.progressManager.popLevelProgress(this);
        }

        this.logger.info("Imported again [{}] advisories out of [{}].", imported, advisoryLinks.size());
    }
}
