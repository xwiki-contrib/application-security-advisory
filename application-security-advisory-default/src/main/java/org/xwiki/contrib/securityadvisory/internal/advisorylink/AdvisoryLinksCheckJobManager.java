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

import org.xwiki.component.annotation.Component;
import org.xwiki.component.manager.ComponentLookupException;
import org.xwiki.context.concurrent.ContextStoreManager;
import org.xwiki.job.Job;
import org.xwiki.job.JobException;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.JobStatusStore;
import org.xwiki.job.event.status.JobStatus;

import com.xpn.xwiki.XWikiContext;

import jakarta.inject.Inject;
import jakarta.inject.Provider;
import jakarta.inject.Singleton;

/**
 * Starts the {@link AdvisoryLinksCheckJob} and gives access to its status.
 *
 * @version $Id$
 * @since 2.3.3
 */
@Component(roles = AdvisoryLinksCheckJobManager.class)
@Singleton
public class AdvisoryLinksCheckJobManager
{
    private static final String JOB_ID_PREFIX = "securityadvisory";

    private static final String JOB_ID_TYPE = "advisorylinkscheck";

    // The entries are looked for in the current wiki.
    private static final List<String> CONTEXT_ENTRIES = List.of("wiki");

    @Inject
    private JobExecutor jobExecutor;

    @Inject
    private JobStatusStore jobStatusStore;

    @Inject
    private ContextStoreManager contextStoreManager;

    @Inject
    private Provider<XWikiContext> contextProvider;

    /**
     * Start a job checking the advisory links of all the entries of the current wiki. If such a job is already running
     * for this wiki, its status is returned instead.
     *
     * @return the status of the started job, or of the running one
     * @throws JobException in case of problem to start the job
     */
    public JobStatus startCheck() throws JobException
    {
        List<String> jobId = getJobId();
        Job runningJob = this.jobExecutor.getJob(jobId);
        if (runningJob != null) {
            return runningJob.getStatus();
        }
        try {
            return this.jobExecutor.execute(AdvisoryLinksCheckJob.JOBTYPE,
                new AdvisoryLinksCheckRequest(jobId, this.contextStoreManager.save(CONTEXT_ENTRIES))).getStatus();
        } catch (ComponentLookupException e) {
            throw new JobException("Failed to save the context of the check of the advisory links", e);
        }
    }

    /**
     * @return the status of the currently running or last executed check of the current wiki, or {@code null} if it
     *     has never been run
     */
    public JobStatus getCheckStatus()
    {
        List<String> jobId = getJobId();
        Job job = this.jobExecutor.getJob(jobId);
        return (job != null) ? job.getStatus() : this.jobStatusStore.getJobStatus(jobId);
    }

    /**
     * The job id holds the wiki, since each wiki has its own entries, and its own administrators.
     */
    private List<String> getJobId()
    {
        return List.of(JOB_ID_PREFIX, JOB_ID_TYPE, this.contextProvider.get().getWikiId());
    }
}
