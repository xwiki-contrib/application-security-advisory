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
package org.xwiki.contrib.securityadvisory;

import java.util.List;
import java.util.Objects;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.script.SecurityAdvisoryScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.container.servlet.HttpServletRequestStub;
import org.xwiki.job.Request;
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.web.XWikiServletRequestStub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Page test for the "Advisory links" administration section of {@code SecurityAdvisoryApplication.Code.Configuration}.
 *
 * @version $Id$
 */
@HTML50ComponentList
@XWikiSyntax21ComponentList
class ConfigurationPageTest extends PageTest
{
    private static final DocumentReference CONFIGURATION =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "Code"), "Configuration");

    private static final String SECTION_SELECTOR = ".securityadvisory-advisory-links";

    private static final String JOB_STATUS_SELECTOR = ".job-status-stub";

    private static final String CHECK_PARAMETER = "securityAdvisoryCheckAdvisoryLinks";

    private static final String REIMPORT_PARAMETER = "securityAdvisoryReimportAdvisories";

    private static final String REIMPORT_SECTION_SELECTOR = ".securityadvisory-advisories-reimport";

    private static final String TOKEN_PARAMETER = "form_token";

    private static final String VALID_TOKEN = "valid";

    private SecurityAdvisoryScriptService securityAdvisoryScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.securityAdvisoryScriptService = mock(SecurityAdvisoryScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "securityadvisory",
            this.securityAdvisoryScriptService);
        CSRFTokenScriptService csrf = mock(CSRFTokenScriptService.class);
        when(csrf.isTokenValid(VALID_TOKEN)).thenReturn(true);
        this.componentManager.registerComponent(ScriptService.class, "csrf", csrf);
        // The administration section is only displayed to administrators.
        when(this.oldcore.getMockRightService().hasAdminRights(this.context)).thenReturn(true);
    }

    @Test
    void displayTheCheckCollapsedWhenNotRunning() throws Exception
    {
        Element section = renderSection();

        assertFalse(section.selectFirst("details").hasAttr("open"));
        assertFalse(section.selectFirst("button").hasAttr("disabled"));
        assertEquals("securityadvisoryapplication.admin.advisoryLinks.button", section.selectFirst("button").text());
        assertNull(section.selectFirst(JOB_STATUS_SELECTOR));
    }

    @Test
    void displayTheRunningCheckExpanded() throws Exception
    {
        JobStatus status = mockCheckStatus(JobStatus.State.RUNNING);
        when(this.securityAdvisoryScriptService.getAdvisoryLinksCheckStatus()).thenReturn(status);

        Element section = renderSection();

        // The administrator follows the running check, which cannot be started again meanwhile.
        assertTrue(section.selectFirst("details").hasAttr("open"));
        assertTrue(section.selectFirst("button").hasAttr("disabled"));
        // The job status display polls the status of the check to refresh itself.
        Element jobStatus = section.selectFirst(JOB_STATUS_SELECTOR);
        assertEquals("securityadvisoryapplication.admin.advisoryLinks", jobStatus.text());
        assertTrue(jobStatus.attr("data-url").contains("jobId=securityadvisory&jobId=advisorylinkscheck&jobId=xwiki"),
            jobStatus.attr("data-url"));
    }

    @Test
    void displayTheFinishedCheckCollapsed() throws Exception
    {
        JobStatus status = mockCheckStatus(JobStatus.State.FINISHED);
        when(this.securityAdvisoryScriptService.getAdvisoryLinksCheckStatus()).thenReturn(status);

        Element section = renderSection();

        // The log of the last check can still be consulted, and the check run again.
        assertFalse(section.selectFirst("details").hasAttr("open"));
        assertFalse(section.selectFirst("button").hasAttr("disabled"));
        assertEquals("securityadvisoryapplication.admin.advisoryLinks",
            section.selectFirst(JOB_STATUS_SELECTOR).text());
    }

    @Test
    void startTheCheckOnPost() throws Exception
    {
        post(VALID_TOKEN);

        renderSection();

        verify(this.securityAdvisoryScriptService).startAdvisoryLinksCheck();
    }

    @Test
    void doNotStartTheCheckWithAnInvalidToken() throws Exception
    {
        post("invalid");

        renderSection();

        verify(this.securityAdvisoryScriptService, never()).startAdvisoryLinksCheck();
    }

    @Test
    void startTheCheckOnlyOnPost() throws Exception
    {
        // A link to the administration must not start the check.
        this.stubRequest.put(CHECK_PARAMETER, "1");
        this.stubRequest.put(TOKEN_PARAMETER, VALID_TOKEN);

        renderSection();

        verify(this.securityAdvisoryScriptService, never()).startAdvisoryLinksCheck();
    }

    @Test
    void displayTheRunningReimportExpanded() throws Exception
    {
        JobStatus status = mockStatus(JobStatus.State.RUNNING, "advisoriesreimport");
        when(this.securityAdvisoryScriptService.getAdvisoriesReimportStatus()).thenReturn(status);

        Element section = renderSection(REIMPORT_SECTION_SELECTOR);

        assertTrue(section.selectFirst("details").hasAttr("open"));
        assertTrue(section.selectFirst("button").hasAttr("disabled"));
        assertEquals("securityadvisoryapplication.admin.advisoriesReimport.button", section.selectFirst("button").text());
        Element jobStatus = section.selectFirst(JOB_STATUS_SELECTOR);
        assertEquals("securityadvisoryapplication.admin.advisoriesReimport", jobStatus.text());
        assertTrue(jobStatus.attr("data-url").contains("jobId=securityadvisory&jobId=advisoriesreimport&jobId=xwiki"),
            jobStatus.attr("data-url"));
    }

    @Test
    void startTheReimportOnPost() throws Exception
    {
        post(REIMPORT_PARAMETER, VALID_TOKEN);

        renderSection(REIMPORT_SECTION_SELECTOR);

        verify(this.securityAdvisoryScriptService).startAdvisoriesReimport();
        verify(this.securityAdvisoryScriptService, never()).startAdvisoryLinksCheck();
    }

    @Test
    void doNotStartTheReimportWithAnInvalidToken() throws Exception
    {
        post(REIMPORT_PARAMETER, "invalid");

        renderSection(REIMPORT_SECTION_SELECTOR);

        verify(this.securityAdvisoryScriptService, never()).startAdvisoriesReimport();
    }

    @Test
    void startTheReimportOnlyOnPost() throws Exception
    {
        this.stubRequest.put(REIMPORT_PARAMETER, "1");
        this.stubRequest.put(TOKEN_PARAMETER, VALID_TOKEN);

        renderSection(REIMPORT_SECTION_SELECTOR);

        verify(this.securityAdvisoryScriptService, never()).startAdvisoriesReimport();
    }

    private JobStatus mockCheckStatus(JobStatus.State state)
    {
        return mockStatus(state, "advisorylinkscheck");
    }

    private JobStatus mockStatus(JobStatus.State state, String jobType)
    {
        JobStatus status = mock(JobStatus.class);
        when(status.getState()).thenReturn(state);
        Request request = mock(Request.class);
        when(request.getId()).thenReturn(List.of("securityadvisory", jobType, "xwiki"));
        when(status.getRequest()).thenReturn(request);
        return status;
    }

    private void post(String token)
    {
        post(CHECK_PARAMETER, token);
    }

    private void post(String parameter, String token)
    {
        this.stubRequest.put(parameter, "1");
        this.stubRequest.put(TOKEN_PARAMETER, token);
        HttpServletRequestStub post = spy(this.stubRequest);
        when(post.getMethod()).thenReturn("POST");
        this.context.setRequest(new XWikiServletRequestStub(post));
    }

    /**
     * Render the code of the "Advisory links" and "Import the advisories again" administration sections, the other
     * sections needing many more services.
     * The administration evaluates the code with Velocity and then parses the result as wiki syntax, which a Velocity
     * macro does as well; the code's own warning against wrapping it in a Velocity macro is about the job logs holding
     * Velocity syntax, which the mocked job status doesn't have.
     */
    private Element renderSection() throws Exception
    {
        return renderSection(SECTION_SELECTOR);
    }

    private Element renderSection(String sectionSelector) throws Exception
    {
        XWikiDocument configuration = loadPage(CONFIGURATION);
        String code = configuration.getXObjects(new LocalDocumentReference("XWiki", "ConfigurableClass")).stream()
            .filter(Objects::nonNull)
            .map(object -> object.getLargeStringValue("codeToExecute"))
            .filter(value -> value.contains("advisoryLinks"))
            .findFirst()
            .orElseThrow();
        // The sections end with the check of the administration rights opened at the start of the code, before the
        // GitHub tokens section.
        String section = code.substring(code.indexOf("#if (\"$!request.get('" + CHECK_PARAMETER + "')\""),
            code.indexOf("(% class=\"securityadvisory-github-tokens\" %)"));
        String jobStatusURLMacro = code.substring(code.indexOf("#macro(securityAdvisoryJobStatusURL"));
        String macroEnd = "\n#end\n";
        jobStatusURLMacro = jobStatusURLMacro.substring(0, jobStatusURLMacro.indexOf(macroEnd) + macroEnd.length());
        // Stands for the job status display of the platform, defined by a template that the page test doesn't have.
        String jobStatusMacro = "#macro(displayJobStatus $status $translationPrefix $statusURL $collapsed)"
            + "<div class=\"job-status-stub\" data-url=\"$escapetool.xml($statusURL)\">$translationPrefix</div>#end\n";
        XWikiDocument administration = new XWikiDocument(new DocumentReference("xwiki", "XWiki", "XWikiPreferences"));
        administration.setContent("{{velocity}}#if ($xwiki.hasAdminRights())\n" + jobStatusURLMacro + jobStatusMacro
            + section + "#end\n{{/velocity}}");
        this.context.setDoc(administration);

        Document html = renderHTMLPage(administration);
        return html.selectFirst(sectionSelector);
    }
}
