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
import org.xwiki.job.event.status.JobStatus;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.LocalDocumentReference;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;

import com.xpn.xwiki.doc.XWikiDocument;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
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

    private SecurityAdvisoryScriptService securityAdvisoryScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.securityAdvisoryScriptService = mock(SecurityAdvisoryScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "securityadvisory",
            this.securityAdvisoryScriptService);
        CSRFTokenScriptService csrf = mock(CSRFTokenScriptService.class);
        when(csrf.isTokenValid(anyString())).thenReturn(true);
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
    }

    @Test
    void displayTheRunningCheckExpanded() throws Exception
    {
        JobStatus status = mock(JobStatus.class);
        when(status.getState()).thenReturn(JobStatus.State.RUNNING);
        when(this.securityAdvisoryScriptService.getAdvisoryLinksCheckStatus()).thenReturn(status);

        Element section = renderSection();

        // The administrator follows the running check, which cannot be started again meanwhile.
        assertTrue(section.selectFirst("details").hasAttr("open"));
        assertTrue(section.selectFirst("button").hasAttr("disabled"));
    }

    @Test
    void startTheCheckOnlyOnPost() throws Exception
    {
        // A link to the administration must not start the check.
        this.request.put("securityAdvisoryCheckAdvisoryLinks", "1");
        this.request.put("form_token", "token");

        renderSection();

        verify(this.securityAdvisoryScriptService, never()).startAdvisoryLinksCheck();
    }

    /**
     * Render the code of the administration section as the administration does.
     */
    private Element renderSection() throws Exception
    {
        XWikiDocument configuration = loadPage(CONFIGURATION);
        String code = configuration.getXObjects(new LocalDocumentReference("XWiki", "ConfigurableClass")).stream()
            .filter(Objects::nonNull)
            .map(object -> object.getLargeStringValue("codeToExecute"))
            .filter(value -> value.contains("advisoryLinks"))
            .findFirst()
            .orElseThrow();
        // Only the "Advisory links" section is rendered, the other sections needing many more services. It ends the
        // code, closing the check of the administration rights opened at its start.
        code = code.substring(code.indexOf("#if(\"$!request.get('securityAdvisoryCheckAdvisoryLinks')\""));
        code = "#if($xwiki.hasAdminRights())\n" + code;
        XWikiDocument administration = new XWikiDocument(new DocumentReference("xwiki", "XWiki", "XWikiPreferences"));
        // The code is evaluated with Velocity, then as wiki syntax.
        administration.setContent("{{velocity}}" + code + "\n{{/velocity}}");
        this.context.setDoc(administration);

        Document html = renderHTMLPage(administration);
        return html.selectFirst(SECTION_SELECTOR);
    }
}
