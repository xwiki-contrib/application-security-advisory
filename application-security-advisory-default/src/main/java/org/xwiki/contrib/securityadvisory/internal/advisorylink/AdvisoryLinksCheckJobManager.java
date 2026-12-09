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

import jakarta.inject.Inject;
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
    private static final List<String> JOB_ID = List.of("securityadvisory", "advisorylinkscheck");

    // The entries are looked for in the current wiki.
    private static final List<String> CONTEXT_ENTRIES = List.of("wiki");

    @Inject
    private JobExecutor jobExecutor;

    @Inject
    private JobStatusStore jobStatusStore;

    @Inject
    private ContextStoreManager contextStoreManager;

    /**
     * Start a job checking the advisory links of all the entries. If such a job is already running, its status is
     * returned instead.
     *
     * @return the status of the started job, or of the running one
     * @throws JobException in case of problem to start the job
     */
    public JobStatus startCheck() throws JobException
    {
        Job runningJob = this.jobExecutor.getJob(JOB_ID);
        if (runningJob != null) {
            return runningJob.getStatus();
        }
        try {
            return this.jobExecutor.execute(AdvisoryLinksCheckJob.JOBTYPE,
                new AdvisoryLinksCheckRequest(JOB_ID, this.contextStoreManager.save(CONTEXT_ENTRIES))).getStatus();
        } catch (ComponentLookupException e) {
            throw new JobException("Failed to save the context of the check of the advisory links", e);
        }
    }

    /**
     * @return the status of the currently running or last executed check, or {@code null} if it has never been run
     */
    public JobStatus getCheckStatus()
    {
        Job job = this.jobExecutor.getJob(JOB_ID);
        return (job != null) ? job.getStatus() : this.jobStatusStore.getJobStatus(JOB_ID);
    }
}
