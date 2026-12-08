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
import java.util.function.Consumer;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.script.SecurityAdvisoryScriptService;
import org.xwiki.localization.Translation;
import org.xwiki.localization.script.LocalizationScriptService;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.rendering.configuration.ExtendedRenderingConfiguration;
import org.xwiki.rendering.internal.util.XWikiSyntaxEscaper;
import org.xwiki.rendering.macro.MacroCategoryManager;
import org.xwiki.rendering.script.RenderingScriptService;
import org.xwiki.script.service.ScriptService;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.page.HTML50ComponentList;
import org.xwiki.test.page.PageTest;
import org.xwiki.test.page.XWikiSyntax21ComponentList;

import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.objects.BaseObject;
import com.xpn.xwiki.objects.classes.BaseClass;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Page test for {@code SecurityAdvisoryApplication.Code.SecurityAdvisoryApplicationSheet}.
 *
 * @version $Id$
 */
@HTML50ComponentList
@XWikiSyntax21ComponentList
@ComponentList({ RenderingScriptService.class, XWikiSyntaxEscaper.class })
class SecurityAdvisoryApplicationSheetPageTest extends PageTest
{
    private static final List<String> CODE_SPACE = List.of("SecurityAdvisoryApplication", "Code");

    private static final DocumentReference ADVISORY_CLASS =
        new DocumentReference("xwiki", CODE_SPACE, "SecurityAdvisoryApplicationClass");

    private static final DocumentReference SHEET =
        new DocumentReference("xwiki", CODE_SPACE, "SecurityAdvisoryApplicationSheet");

    private static final DocumentReference ADVISORY =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "Data"), "Advisory");

    private static final String NEXT_STEP_KEY_PREFIX = "securityadvisoryapplication.sheet.nextstep.";

    private static final String NEXT_STEP_SELECTOR = ".box.infomessage";

    private static final String CVE_ID = "cveId";

    private static final String CVE_ID_INPUT_NAME =
        "SecurityAdvisoryApplication.Code.SecurityAdvisoryApplicationClass_0_cveId";

    private static final String CVE_ID_VALUE = "CVE-2026-12345";

    private static final String ADVISORY_LINK =
        "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-aaaa-bbbb-cccc";

    private static final String ADVISORY_LINK_PROPERTY = "advisoryLink";

    private static final String INVALID_LINK_SELECTOR = ".securityadvisory-invalid-link";

    private LocalizationScriptService localizationScriptService;

    private SecurityAdvisoryScriptService securityAdvisoryScriptService;

    @BeforeEach
    void setUp() throws Exception
    {
        this.securityAdvisoryScriptService = mock(SecurityAdvisoryScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "securityadvisory",
            this.securityAdvisoryScriptService);
        when(this.securityAdvisoryScriptService.isAdvisoryLink(ADVISORY_LINK)).thenReturn(true);
        // Required by the rendering script service, which the sheet uses to escape values.
        this.componentManager.registerMockComponent(ExtendedRenderingConfiguration.class);
        this.componentManager.registerMockComponent(MacroCategoryManager.class);
        this.localizationScriptService = this.componentManager.getInstance(ScriptService.class, "localization");

        loadPage(new DocumentReference("xwiki", CODE_SPACE, "SecurityAdvisoryMacros"));
        loadPage(SHEET);
    }

    @Test
    void displayNextStepOfStatus() throws Exception
    {
        String nextStepKey = NEXT_STEP_KEY_PREFIX + "DRAFT";
        when(this.localizationScriptService.get(nextStepKey)).thenReturn(mock(Translation.class));

        Document html = renderAdvisory("DRAFT");

        assertEquals(nextStepKey, html.select(NEXT_STEP_SELECTOR).text());
    }

    @Test
    void displayNoNextStepForStatusWithoutMessage() throws Exception
    {
        Document html = renderAdvisory("UNKNOWN");

        assertEquals(List.of(), html.select(NEXT_STEP_SELECTOR).eachText());
    }

    @Test
    void displayNextStepAsText() throws Exception
    {
        when(this.localizationScriptService.get(anyString())).thenReturn(mock(Translation.class));
        String status = "DRAFT {{/html}}**bold**<em>emphasis</em>{{html}}";

        Document html = renderAdvisory(status);

        assertEquals(NEXT_STEP_KEY_PREFIX + status, html.select(NEXT_STEP_SELECTOR).text());
        assertEquals(List.of(), html.select("strong, em").eachText());
    }

    @Test
    void editCveId() throws Exception
    {
        this.context.setAction("edit");
        // Set by the edit action: it's what makes $doc.display() output the edit form of the properties.
        this.context.put("display", "edit");

        Document html = renderAdvisoryWithCveId(CVE_ID_VALUE);

        assertEquals(CVE_ID_VALUE, html.getElementsByAttributeValue("name", CVE_ID_INPUT_NAME).val());
        assertEquals(List.of("label"),
            html.getElementsByAttributeValue("for", CVE_ID_INPUT_NAME).stream().map(Element::tagName).toList());
    }

    @Test
    void viewCveIdAsLink() throws Exception
    {
        Document html = renderAdvisoryWithCveId(CVE_ID_VALUE);

        Elements links = html.select("dd a");
        assertEquals(List.of(CVE_ID_VALUE), links.eachText());
        assertEquals(List.of("https://www.cve.org/CVERecord?id=" + CVE_ID_VALUE), links.eachAttr("href"));
    }

    @Test
    void viewCveIdWithoutCveFormatAsText() throws Exception
    {
        String cveId = "CVE-2026-12345\"><em>emphasis</em>";

        Document html = renderAdvisoryWithCveId(cveId);

        assertEquals(List.of(), html.select("dd a, em").eachText());
        assertEquals(List.of(cveId), html.select("dd:containsOwn(CVE-2026-12345)").eachText());
    }

    private Document renderAdvisoryWithCveId(String cveId) throws Exception
    {
        XWikiDocument advisoryClass = this.xwiki.getDocument(ADVISORY_CLASS, this.context);
        BaseClass xclass = advisoryClass.getXClass();
        xclass.addTextField(CVE_ID, CVE_ID, 255);
        this.xwiki.saveDocument(advisoryClass, this.context);

        return renderAdvisory("DRAFT", object -> object.setStringValue(CVE_ID, cveId));
    }

    @Test
    void displayNoWarningForAdvisoryLink() throws Exception
    {
        Document html = renderAdvisory("DRAFT");

        assertEquals(List.of(), html.select(INVALID_LINK_SELECTOR).eachText());
    }

    @Test
    void displayInvalidAdvisoryLinkWarning() throws Exception
    {
        Document html =
            renderAdvisory("ANNOUNCED", object -> object.setStringValue(ADVISORY_LINK_PROPERTY, "1.3.0,1.2.4"));

        assertEquals(List.of("securityadvisoryapplication.sheet.advisoryLink.invalid"),
            html.select(INVALID_LINK_SELECTOR).eachText());
    }

    private Document renderAdvisory(String status) throws Exception
    {
        return renderAdvisory(status, object -> { });
    }

    private Document renderAdvisory(String status, Consumer<BaseObject> objectSetup) throws Exception
    {
        XWikiDocument advisory = new XWikiDocument(ADVISORY);
        BaseObject advisoryObject = advisory.newXObject(ADVISORY_CLASS, this.context);
        advisoryObject.setStringValue("status", status);
        advisoryObject.setStringValue(ADVISORY_LINK_PROPERTY, ADVISORY_LINK);
        objectSetup.accept(advisoryObject);
        // The sheet is included with the advisory as the current document, which is what the sheet mechanism does
        // and what the sheet relies on to find the advisory object.
        advisory.setContent("{{include reference=\"SecurityAdvisoryApplication.Code.SecurityAdvisoryApplicationSheet\" "
            + "context=\"current\"/}}");
        this.xwiki.saveDocument(advisory, this.context);
        this.context.setDoc(advisory);

        return renderHTMLPage(advisory);
    }
}
