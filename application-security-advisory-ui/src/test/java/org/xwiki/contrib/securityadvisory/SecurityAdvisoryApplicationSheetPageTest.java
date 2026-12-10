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
import java.util.Map;
import java.util.function.Consumer;

import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.container.servlet.HttpServletRequestStub;
import org.xwiki.container.servlet.HttpServletResponseStub;
import org.xwiki.contrib.securityadvisory.internal.cve.CveReadinessProblem;
import org.xwiki.contrib.securityadvisory.script.SecurityAdvisoryScriptService;
import org.xwiki.csrf.script.CSRFTokenScriptService;
import org.xwiki.localization.Translation;
import org.xwiki.localization.script.LocalizationScriptService;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.script.ModelScriptService;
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
import com.xpn.xwiki.web.XWikiServletRequestStub;
import com.xpn.xwiki.web.XWikiServletResponseStub;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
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

    private static final String DISCLOSED = "DISCLOSED";

    private static final String JSON_RESPONSE_SELECTOR = ".json-response-stub";

    private static final String VALID_TOKEN = "valid";

    private static final String CLASS_PREFIX = "SecurityAdvisoryApplication.Code.SecurityAdvisory";

    private static final String WEAKNESS_CLASS = CLASS_PREFIX + "WeaknessClass";

    private static final String CREDIT_CLASS = CLASS_PREFIX + "CreditClass";

    private static final String REFERENCE_CLASS = CLASS_PREFIX + "ReferenceClass";

    private static final String COMPLETED = "COMPLETED";

    private static final String HAS_EDIT = "hasEdit";

    private static final String CVE_READINESS_SELECTOR = ".securityadvisory-cve-readiness li";

    private static final String CVE_DOWNLOAD_SELECTOR = ".securityadvisory-cve-download";

    private static final String NAME = "name";

    private static final String KIND = "kind";

    private static final String URL = "url";

    private static final String CVE_DESCRIPTION = "cveDescription";

    private static final String CVE_RECORD = "{\"dataType\": \"CVE_RECORD\"}";

    private LocalizationScriptService localizationScriptService;

    private SecurityAdvisoryScriptService securityAdvisoryScriptService;

    private String contentPrefix = "";

    @BeforeEach
    void setUp() throws Exception
    {
        this.securityAdvisoryScriptService = mock(SecurityAdvisoryScriptService.class);
        this.componentManager.registerComponent(ScriptService.class, "securityadvisory",
            this.securityAdvisoryScriptService);
        when(this.securityAdvisoryScriptService.isGitHubAdvisoryLink(ADVISORY_LINK)).thenReturn(true);
        // Required by the rendering script service, which the sheet uses to escape values.
        this.componentManager.registerMockComponent(ExtendedRenderingConfiguration.class);
        this.componentManager.registerMockComponent(MacroCategoryManager.class);
        this.localizationScriptService = this.componentManager.getInstance(ScriptService.class, "localization");
        CSRFTokenScriptService csrf = mock(CSRFTokenScriptService.class);
        when(csrf.isTokenValid(VALID_TOKEN)).thenReturn(true);
        this.componentManager.registerComponent(ScriptService.class, "csrf", csrf);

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
        registerVelocityTool("hasEdit", true);

        Document html = renderAdvisory("DRAFT");

        assertEquals(List.of(), html.select(INVALID_LINK_SELECTOR).eachText());
    }

    @Test
    void displayInvalidAdvisoryLinkWarning() throws Exception
    {
        registerVelocityTool("hasEdit", true);

        Document html = renderAdvisoryWithLink("ANNOUNCED", "1.3.0,1.2.4");

        assertEquals(List.of("securityadvisoryapplication.sheet.advisoryLink.invalid"),
            html.select(INVALID_LINK_SELECTOR).eachText());
    }

    @Test
    void displayInvalidAdvisoryLinkWarningOnlyToEditors() throws Exception
    {
        Document html = renderAdvisoryWithLink("ANNOUNCED", "1.3.0,1.2.4");

        assertEquals(List.of(), html.select(INVALID_LINK_SELECTOR).eachText());
    }

    @Test
    void displayNoWarningForBlankLinkNorForEntriesNotImportedAnyLonger() throws Exception
    {
        registerVelocityTool("hasEdit", true);

        // The GitHub advisory might not exist yet.
        assertEquals(List.of(), renderAdvisoryWithLink("DRAFT", " ").select(INVALID_LINK_SELECTOR).eachText());
        assertEquals(List.of(),
            renderAdvisoryWithLink(DISCLOSED, "1.3.0,1.2.4").select(INVALID_LINK_SELECTOR).eachText());
        assertEquals(List.of(),
            renderAdvisoryWithLink("DISCARDED", "1.3.0,1.2.4").select(INVALID_LINK_SELECTOR).eachText());
    }

    @Test
    void disclose() throws Exception
    {
        DocumentReference publicReference =
            new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "DisclosedEntries"), "Advisory");
        when(this.securityAdvisoryScriptService.getPublicReference(ADVISORY)).thenReturn(publicReference);

        Document html = postDisclose();

        verify(this.securityAdvisoryScriptService).setStatus(ADVISORY, SecurityAdvisory.State.DISCLOSED);
        assertEquals("true", html.selectFirst(JSON_RESPONSE_SELECTOR).attr("data-success"));
    }

    @Test
    void refuseDisclosingAnAdvisoryHeldByOtherEntries() throws Exception
    {
        DocumentReference duplicate =
            new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "Data"), "Duplicate");
        when(this.securityAdvisoryScriptService.hasDuplicates(ADVISORY)).thenReturn(true);
        when(this.securityAdvisoryScriptService.getDuplicates(ADVISORY)).thenReturn(List.of(duplicate));
        ModelScriptService modelScriptService = mock(ModelScriptService.class);
        when(modelScriptService.serialize(duplicate, "local")).thenReturn("SecurityAdvisoryApplication.Data.Duplicate");
        this.componentManager.registerComponent(ScriptService.class, "model", modelScriptService);
        String key = "securityadvisoryapplication.sheet.disclose.duplicates";
        when(this.localizationScriptService.render(eq(key), anyCollection()))
            .thenAnswer(invocation -> key + " " + invocation.getArgument(1));

        Element response = postDisclose().selectFirst(JSON_RESPONSE_SELECTOR);

        verify(this.securityAdvisoryScriptService, never()).setStatus(any(), any());
        assertEquals("false", response.attr("data-success"));
        assertEquals(key + " [SecurityAdvisoryApplication.Data.Duplicate]", response.text());
    }

    @Test
    void refuseDisclosingAnAdvisoryHeldByOtherEntriesWithoutNamingTheHiddenOnes() throws Exception
    {
        when(this.securityAdvisoryScriptService.hasDuplicates(ADVISORY)).thenReturn(true);

        Element response = postDisclose().selectFirst(JSON_RESPONSE_SELECTOR);

        verify(this.securityAdvisoryScriptService, never()).setStatus(any(), any());
        assertEquals("false", response.attr("data-success"));
        assertEquals("securityadvisoryapplication.sheet.disclose.hiddenDuplicates", response.text());
    }

    @Test
    void displayCveReadinessProblemsToEditors() throws Exception
    {
        registerVelocityTool(HAS_EDIT, true);
        String key = "securityadvisoryapplication.cve.readiness.invalidCveId";
        when(this.securityAdvisoryScriptService.getCveReadinessProblems(ADVISORY)).thenReturn(List.of(
            new CveReadinessProblem("missingCveId", List.of()),
            new CveReadinessProblem("invalidCveId", List.of("<em>CVE</em>"))));
        when(this.localizationScriptService.render(anyString(), anyCollection()))
            .thenAnswer(invocation -> invocation.getArgument(0) + " " + invocation.getArgument(1));

        Document html = renderAdvisory(COMPLETED);

        assertEquals(List.of("securityadvisoryapplication.cve.readiness.missingCveId []", key + " [<em>CVE</em>]"),
            html.select(CVE_READINESS_SELECTOR).eachText());
        assertEquals(List.of(), html.select(CVE_DOWNLOAD_SELECTOR).eachText());
    }

    @Test
    void displayCveReadinessProblemsOnlyToEditorsOfCompletedAdvisories() throws Exception
    {
        when(this.securityAdvisoryScriptService.getCveReadinessProblems(ADVISORY))
            .thenReturn(List.of(new CveReadinessProblem("missingCveId", List.of())));

        assertEquals(List.of(), renderAdvisory(COMPLETED).select(CVE_READINESS_SELECTOR).eachText());

        registerVelocityTool(HAS_EDIT, true);
        assertEquals(List.of(), renderAdvisory("DRAFT").select(CVE_READINESS_SELECTOR).eachText());
        verify(this.securityAdvisoryScriptService).getCveReadinessProblems(ADVISORY);
    }

    @Test
    void displayCveDownloadOfReadyAdvisories() throws Exception
    {
        Document html = renderAdvisory(COMPLETED);

        assertEquals(List.of("/xwiki/bin/get/SecurityAdvisoryApplication/Data/Advisory?cveRecord=1"),
            html.select(CVE_DOWNLOAD_SELECTOR).eachAttr("href"));
        assertEquals(List.of(), renderAdvisory("DRAFT").select(CVE_DOWNLOAD_SELECTOR).eachText());
    }

    @Test
    void viewCveData() throws Exception
    {
        Document html = renderAdvisory(COMPLETED, object -> {
            object.setLargeStringValue(CVE_DESCRIPTION, "First line\n<em>second</em> line");
            object.setStringValue("sourceRepository", "https://github.com/xwiki/xwiki-platform");
            object.setLargeStringValue("workaround", "javascript:alert(1)");
        }, advisory -> {
            addListItem(advisory, WEAKNESS_CLASS, Map.of("cweId", "CWE-94", NAME, "Code Injection"));
            addListItem(advisory, WEAKNESS_CLASS, Map.of("cweId", "Other"));
            addListItem(advisory, CREDIT_CLASS, Map.of(NAME, "Alice", "type", "finder"));
            addListItem(advisory, REFERENCE_CLASS, Map.of(KIND, "patch", URL, "https://github.com/commit/1"));
            addListItem(advisory, REFERENCE_CLASS,
                Map.of(KIND, "issue", URL, "https://jira.xwiki.org/browse/XWIKI-1", NAME, "XWIKI-1"));
            addListItem(advisory, REFERENCE_CLASS, Map.of(URL, "javascript:alert(1)", NAME, "Script"));
        });

        assertEquals("First line\n<em>second</em> line", html.selectFirst(".securityadvisory-cve-text").wholeText());
        assertEquals(List.of("https://github.com/xwiki/xwiki-platform", "https://cwe.mitre.org/data/definitions/94.html",
            "https://github.com/commit/1", "https://jira.xwiki.org/browse/XWIKI-1"),
            html.select(".securityadvisory-cve dl a").eachAttr("href"));
        assertEquals(List.of("CWE-94: Code Injection", "Other"),
            html.select(".securityadvisory-cve-weaknesses li").eachText());
        assertEquals(List.of("Alice (" + CREDIT_CLASS + "_type_finder)"),
            html.select(".securityadvisory-cve-credits li").eachText());
        assertEquals(List.of("XWIKI-1"), html.select(".securityadvisory-cve-references-issues li").eachText());
        assertEquals(List.of("Script"), html.select(".securityadvisory-cve-references-others li").eachText());
        assertEquals(List.of(), html.select("em").eachText());
    }

    @Test
    void editCveData() throws Exception
    {
        this.context.setAction("edit");
        this.context.put("display", "edit");

        Document html = renderAdvisory(COMPLETED, object -> object.setLargeStringValue(CVE_DESCRIPTION, "Text"),
            advisory -> {
                addListItem(advisory, REFERENCE_CLASS, Map.of(KIND, "issue", URL, "https://jira.xwiki.org"));
                addListItem(advisory, REFERENCE_CLASS, Map.of(KIND, "patch", URL, "https://github.com"));
                advisory.removeXObject(advisory.getXObject(
                    new DocumentReference("xwiki", CODE_SPACE, "SecurityAdvisoryReferenceClass"), 0));
            });

        String descriptionName = "SecurityAdvisoryApplication.Code.SecurityAdvisoryApplicationClass_0_cveDescription";
        assertEquals("Text", html.getElementsByAttributeValue(NAME, descriptionName).val());
        assertEquals(List.of("label", "textarea"), html.select("[name=" + descriptionName + "], [for="
            + descriptionName + "]").stream().map(Element::tagName).toList());
        Element references = html.select(".securityadvisory-cve-list").get(2);
        assertEquals(List.of(REFERENCE_CLASS + "_1_kind", REFERENCE_CLASS + "_1_url", REFERENCE_CLASS + "_1_name"),
            references.select("tbody [name]").eachAttr(NAME));
        assertEquals("patch", references.select("tbody select option[selected]").val());
        assertEquals("https://github.com", references.select("tbody input").first().val());
        assertEquals(List.of(REFERENCE_CLASS + "_1"), references.select("tbody [data-object]").eachAttr("data-object"));
        assertEquals("2", references.selectFirst(".securityadvisory-cve-add").attr("data-next-number"));
        assertEquals(List.of("updateOrCreate"), html.getElementsByAttributeValue(NAME, "objectPolicy").eachAttr("value"));
        assertEquals(List.of(), html.select(CVE_DOWNLOAD_SELECTOR).eachText());
    }

    @Test
    void downloadCveRecord() throws Exception
    {
        when(this.securityAdvisoryScriptService.exportCveRecord(ADVISORY)).thenReturn(CVE_RECORD);
        HttpServletResponseStub response = spyResponse();
        this.stubRequest.put("cveRecord", "1");
        // Stands for the macro of the platform writing the response, defined by a template that the page test
        // doesn't have.
        this.contentPrefix = "{{velocity}}#macro(rawResponse $data $type)"
            + "{{html clean=\"false\"}}<div class=\"raw-response-stub\" data-type=\"$type\">"
            + "$escapetool.xml($data)</div>{{/html}}#end{{/velocity}}\n\n";

        Element raw = renderAdvisory(COMPLETED, object -> object.setStringValue(CVE_ID, " CVE-2026-12345 "))
            .selectFirst(".raw-response-stub");

        assertEquals(CVE_RECORD, raw.text());
        assertEquals("application/json", raw.attr("data-type"));
        verify(response).setHeader("Content-Disposition", "attachment; filename=\"CVE-2026-12345.json\"");
    }

    @Test
    void refuseDownloadingCveRecordOfAdvisoryNotReady() throws Exception
    {
        when(this.securityAdvisoryScriptService.getCveReadinessProblems(ADVISORY))
            .thenReturn(List.of(new CveReadinessProblem("missingCveId", List.of())));
        HttpServletResponseStub response = spyResponse();
        this.stubRequest.put("cveRecord", "1");

        Document html = renderAdvisory(COMPLETED);

        verify(response).sendError(409, "securityadvisoryapplication.sheet.cve.notReady");
        verify(this.securityAdvisoryScriptService, never()).exportCveRecord(any());
        assertNull(html.selectFirst(".securityadvisory-cve"));
    }

    private HttpServletResponseStub spyResponse()
    {
        HttpServletResponseStub response = spy(this.stubResponse);
        this.context.setResponse(new XWikiServletResponseStub(response));
        return response;
    }

    private static void addListItem(XWikiDocument advisory, String className, Map<String, String> values)
    {
        BaseObject item = new BaseObject();
        item.setXClassReference(new DocumentReference("xwiki", CODE_SPACE,
            className.substring(className.lastIndexOf('.') + 1)));
        values.forEach(item::setStringValue);
        advisory.addXObject(item);
    }

    private Document postDisclose() throws Exception
    {
        registerVelocityTool("hasEdit", true);
        when(this.securityAdvisoryScriptService.canDisclose(ADVISORY)).thenReturn(true);
        this.stubRequest.put("status", DISCLOSED);
        this.stubRequest.put("form_token", VALID_TOKEN);
        HttpServletRequestStub post = spy(this.stubRequest);
        when(post.getMethod()).thenReturn("POST");
        this.context.setRequest(new XWikiServletRequestStub(post));
        // Stands for the macro of the platform writing the JSON response, defined by a template that the page test
        // doesn't have.
        this.contentPrefix = "{{velocity}}#macro(jsonResponse $response)"
            + "{{html clean=\"false\"}}<div class=\"json-response-stub\" data-success=\"$response.success\">"
            + "$escapetool.xml($response.message)</div>{{/html}}#end{{/velocity}}\n\n";

        return renderAdvisory("DISCLOSABLE");
    }

    private Document renderAdvisoryWithLink(String status, String advisoryLink) throws Exception
    {
        return renderAdvisory(status, object -> object.setStringValue(ADVISORY_LINK_PROPERTY, advisoryLink));
    }

    private Document renderAdvisory(String status) throws Exception
    {
        return renderAdvisory(status, object -> { });
    }

    private Document renderAdvisory(String status, Consumer<BaseObject> objectSetup) throws Exception
    {
        return renderAdvisory(status, objectSetup, advisory -> { });
    }

    private Document renderAdvisory(String status, Consumer<BaseObject> objectSetup,
        Consumer<XWikiDocument> documentSetup) throws Exception
    {
        XWikiDocument advisory = new XWikiDocument(ADVISORY);
        BaseObject advisoryObject = advisory.newXObject(ADVISORY_CLASS, this.context);
        advisoryObject.setStringValue("status", status);
        advisoryObject.setStringValue(ADVISORY_LINK_PROPERTY, ADVISORY_LINK);
        objectSetup.accept(advisoryObject);
        documentSetup.accept(advisory);
        // The sheet is included with the advisory as the current document, which is what the sheet mechanism does
        // and what the sheet relies on to find the advisory object.
        advisory.setContent(this.contentPrefix
            + "{{include reference=\"SecurityAdvisoryApplication.Code.SecurityAdvisoryApplicationSheet\" "
            + "context=\"current\"/}}");
        this.xwiki.saveDocument(advisory, this.context);
        this.context.setDoc(advisory);

        return renderHTMLPage(advisory);
    }
}
