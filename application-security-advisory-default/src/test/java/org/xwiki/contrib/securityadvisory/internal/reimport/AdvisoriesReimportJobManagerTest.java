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

import java.io.Serializable;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.xwiki.context.concurrent.ContextStoreManager;
import org.xwiki.job.Job;
import org.xwiki.job.JobExecutor;
import org.xwiki.job.JobStatusStore;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWikiContext;

import jakarta.inject.Provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link AdvisoriesReimportJobManager}.
 *
 * @version $Id$
 */
@ComponentTest
class AdvisoriesReimportJobManagerTest
{
    @InjectMockComponents
    private AdvisoriesReimportJobManager jobManager;

    @MockComponent
    private JobExecutor jobExecutor;

    @MockComponent
    private JobStatusStore jobStatusStore;

    @MockComponent
    private ContextStoreManager contextStoreManager;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    private final XWikiContext context = mock(XWikiContext.class);

    @BeforeEach
    void setUp()
    {
        when(this.contextProvider.get()).thenReturn(this.context);
        when(this.context.getWikiId()).thenReturn("xwiki");
    }

    @Test
    void startReimportAndGetStatus() throws Exception
    {
        assertNull(this.jobManager.getReimportStatus());

        Map<String, Serializable> savedContext = Map.of("wiki", "xwiki", "user", "XWiki.Admin");
        when(this.contextStoreManager.save(List.of("wiki", "user"))).thenReturn(savedContext);
        Job job = mock(Job.class);
        JobStatus jobStatus = mock(JobStatus.class);
        when(job.getStatus()).thenReturn(jobStatus);
        when(this.jobExecutor.execute(eq(AdvisoriesReimportJob.JOBTYPE), any(AdvisoriesReimportRequest.class)))
            .thenReturn(job);

        assertSame(jobStatus, this.jobManager.startReimport());

        // The job imports the entries of the wiki it was started from, as the user who started it.
        ArgumentCaptor<AdvisoriesReimportRequest> request = ArgumentCaptor.forClass(AdvisoriesReimportRequest.class);
        verify(this.jobExecutor).execute(eq(AdvisoriesReimportJob.JOBTYPE), request.capture());
        assertEquals(savedContext, request.getValue().getContext());

        // While the job is running, its status is returned instead of starting another one.
        when(this.jobExecutor.getJob(request.getValue().getId())).thenReturn(job);
        assertSame(jobStatus, this.jobManager.startReimport());
        assertSame(jobStatus, this.jobManager.getReimportStatus());
        verify(this.jobExecutor, times(1)).execute(any(), any());

        // Once finished, the stored status of the last job is returned.
        JobStatus storedStatus = mock(JobStatus.class);
        when(this.jobExecutor.getJob(request.getValue().getId())).thenReturn(null);
        when(this.jobStatusStore.getJobStatus(request.getValue().getId())).thenReturn(storedStatus);
        assertSame(storedStatus, this.jobManager.getReimportStatus());
    }

    @Test
    void eachWikiHasItsOwnReimport() throws Exception
    {
        Job job = mock(Job.class);
        when(this.jobExecutor.execute(eq(AdvisoriesReimportJob.JOBTYPE), any(AdvisoriesReimportRequest.class)))
            .thenReturn(job);
        this.jobManager.startReimport();
        ArgumentCaptor<AdvisoriesReimportRequest> request = ArgumentCaptor.forClass(AdvisoriesReimportRequest.class);
        verify(this.jobExecutor).execute(eq(AdvisoriesReimportJob.JOBTYPE), request.capture());
        List<String> mainWikiJobId = request.getValue().getId();
        when(this.jobExecutor.getJob(mainWikiJobId)).thenReturn(job);
        when(this.jobStatusStore.getJobStatus(mainWikiJobId)).thenReturn(mock(JobStatus.class));

        // The import running on the main wiki is neither returned nor reused for another wiki.
        when(this.context.getWikiId()).thenReturn("subwiki");
        assertNull(this.jobManager.getReimportStatus());
        this.jobManager.startReimport();

        verify(this.jobExecutor, times(2)).execute(eq(AdvisoriesReimportJob.JOBTYPE), request.capture());
        assertNotEquals(mainWikiJobId, request.getValue().getId());
    }
}
