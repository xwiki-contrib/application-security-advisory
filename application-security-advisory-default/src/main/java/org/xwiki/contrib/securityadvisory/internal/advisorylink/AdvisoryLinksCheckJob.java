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
import java.util.Map;

import org.xwiki.component.annotation.Component;
import org.xwiki.job.AbstractJob;
import org.xwiki.job.DefaultJobStatus;
import org.xwiki.job.GroupedJob;
import org.xwiki.job.JobGroupPath;
import org.xwiki.model.reference.DocumentReference;

import jakarta.inject.Inject;
import jakarta.inject.Named;

/**
 * Job going once through all the security entries of the wiki to report, in its log, the entries that the importer
 * cannot match with their advisory, the advisories held by several entries, and the titles shared by entries that might
 * hold the same advisory, so that an administrator can fix them.
 * The new entries are checked when they're created instead: see {@link AdvisoryLinkListener} and the importer.
 *
 * @version $Id$
 * @since 2.3.3
 */
@Component
@Named(AdvisoryLinksCheckJob.JOBTYPE)
public class AdvisoryLinksCheckJob
    extends AbstractJob<AdvisoryLinksCheckRequest, DefaultJobStatus<AdvisoryLinksCheckRequest>> implements GroupedJob
{
    /**
     * The type of the job.
     */
    public static final String JOBTYPE = "securityadvisory.advisorylinkscheck";

    private static final JobGroupPath GROUP_PATH =
        new JobGroupPath(List.of("securityadvisory", "advisorylinkscheck"));

    @Inject
    private AdvisoryLinkChecker advisoryLinkChecker;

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
        List<DocumentReference> entriesWithoutLink = this.advisoryLinkChecker.getEntriesWithoutGitHubAdvisoryLink();
        for (DocumentReference entry : entriesWithoutLink) {
            this.logger.warn("The advisory link of the entry [{}] does not point to a GitHub advisory.", entry);
        }
        Map<String, List<DocumentReference>> duplicatedAdvisories =
            this.advisoryLinkChecker.getDuplicatedAdvisories();
        for (Map.Entry<String, List<DocumentReference>> duplicatedAdvisory : duplicatedAdvisories.entrySet()) {
            this.logger.warn("The advisory [{}] is held by several entries: {}.", duplicatedAdvisory.getKey(),
                duplicatedAdvisory.getValue());
        }
        Map<String, List<DocumentReference>> likelyDuplicatedEntries =
            this.advisoryLinkChecker.getLikelyDuplicatedEntries();
        for (Map.Entry<String, List<DocumentReference>> likelyDuplicates : likelyDuplicatedEntries.entrySet()) {
            this.logger.warn("The entries {} have the same title [{}] and might hold the same advisory.",
                likelyDuplicates.getValue(), likelyDuplicates.getKey());
        }
        this.logger.info("Found [{}] entries whose advisory link does not point to a GitHub advisory, [{}] "
            + "advisories held by several entries, and [{}] titles shared by entries that might hold the same "
            + "advisory.", entriesWithoutLink.size(), duplicatedAdvisories.size(), likelyDuplicatedEntries.size());
    }
}
