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
package org.xwiki.contrib.securityadvisory.internal.cve;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.AdvisoryReference;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.internal.DisclosedAdvisoryPublisher;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.security.authorization.AuthorizationManager;
import org.xwiki.security.authorization.Right;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersion;
import com.networknt.schema.ValidationMessage;
import com.xpn.xwiki.XWiki;
import com.xpn.xwiki.XWikiContext;

import jakarta.inject.Provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link CveRecordExporter}.
 *
 * @version $Id$
 */
@ComponentTest
class CveRecordExporterTest
{
    private static final String NIL_UUID = "00000000-0000-4000-8000-000000000000";

    private static final DocumentReference PUBLIC_REFERENCE =
        new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "DisclosedEntries"),
            "GHSA-xphf-hcp7-63w5");

    private static final String PUBLIC_URL =
        "https://www.xwiki.org/xwiki/bin/view/SecurityAdvisoryApplication/DisclosedEntries/GHSA-xphf-hcp7-63w5";

    private final ObjectMapper objectMapper = new ObjectMapper();

    @InjectMockComponents
    private CveRecordExporter exporter;

    @MockComponent
    private CveReadinessChecker readinessChecker;

    @MockComponent
    private PackageRepositoryFinder packageRepositoryFinder;

    @MockComponent
    private SecurityAdvisoryConfiguration configuration;

    @MockComponent
    private DisclosedAdvisoryPublisher disclosedAdvisoryPublisher;

    @MockComponent
    private AuthorizationManager authorizationManager;

    @MockComponent
    private Provider<XWikiContext> contextProvider;

    private XWiki xwiki;

    @BeforeEach
    void setUp()
    {
        when(this.configuration.getCveVendor()).thenReturn("xwiki");
        when(this.packageRepositoryFinder.find(any()))
            .thenReturn(Optional.of("https://nexus.xwiki.org/nexus/content/groups/public"));
        when(this.disclosedAdvisoryPublisher.getPublicReference(CveTestAdvisories.REFERENCE))
            .thenReturn(PUBLIC_REFERENCE);
        XWikiContext context = mock(XWikiContext.class);
        this.xwiki = mock(XWiki.class);
        when(this.contextProvider.get()).thenReturn(context);
        when(context.getWiki()).thenReturn(this.xwiki);
        when(this.xwiki.getExternalURL(PUBLIC_REFERENCE, "view", null, null, context)).thenReturn(PUBLIC_URL);
    }

    private JsonNode readResource(String path) throws IOException
    {
        try (InputStream stream = getClass().getResourceAsStream(path)) {
            return this.objectMapper.readTree(stream);
        }
    }

    /**
     * Validate the container against the CVE record schema, wrapped in a record with placeholders for what CVE
     * Services fills.
     */
    private void assertValidRecord(JsonNode container) throws IOException
    {
        ObjectNode record = this.objectMapper.createObjectNode();
        record.put("dataType", "CVE_RECORD");
        record.put("dataVersion", "5.2.0");
        ObjectNode metadata = record.putObject("cveMetadata");
        metadata.put("cveId", "CVE-2026-144296");
        metadata.put("assignerOrgId", NIL_UUID);
        metadata.put("state", "PUBLISHED");
        ObjectNode cna = container.deepCopy();
        cna.putObject("providerMetadata").put("orgId", NIL_UUID);
        record.putObject("containers").set("cna", cna);

        JsonSchema schema = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V7)
            .getSchema(readResource("/cve/CVE_Record_Format_bundled.json"));
        Set<ValidationMessage> errors = schema.validate(record);
        assertEquals(Set.of(), errors);
    }

    @Test
    void export() throws Exception
    {
        JsonNode container = this.objectMapper.readTree(this.exporter.export(CveTestAdvisories.completeAdvisory()));

        assertEquals(readResource("/cve/GHSA-xphf-hcp7-63w5.json"), container);
        assertValidRecord(container);
    }

    @Test
    void exportDisclosedAdvisoryWithOptionalFields() throws Exception
    {
        when(this.xwiki.exists(PUBLIC_REFERENCE, this.contextProvider.get())).thenReturn(true);
        when(this.authorizationManager.hasAccess(Right.VIEW, null, PUBLIC_REFERENCE)).thenReturn(true);
        SecurityAdvisory advisory = CveTestAdvisories.completeAdvisory()
            .setState(SecurityAdvisory.State.DISCLOSED)
            .setWorkaround("Edit the page ReleaseCode.ReleaseSheetHeader.")
            .setSolution("Upgrade to XWiki 17.10.9 or 18.4.0.")
            .setConfiguration("The Release Application must be installed.");
        advisory.getReferences().add(new AdvisoryReference(AdvisoryReference.Kind.CUSTOM,
            "https://www.xwiki.org/xwiki/bin/view/Main/SecurityPolicy", "Security policy"));
        advisory.getReferences().add(new AdvisoryReference(AdvisoryReference.Kind.CUSTOM,
            "https://jira.xwiki.org/browse/XWIKI-24227", "Duplicate of the issue"));

        JsonNode container = this.objectMapper.readTree(this.exporter.export(advisory));

        ArrayNode references = (ArrayNode) container.get("references");
        assertEquals(5, references.size());
        assertEquals(PUBLIC_URL, references.get(1).get("url").asText());
        assertEquals("vendor-advisory", references.get(1).get("tags").get(0).asText());
        assertEquals("Security policy", references.get(4).get("name").asText());
        assertEquals(null, references.get(4).get("tags"));
        assertEquals("Edit the page ReleaseCode.ReleaseSheetHeader.",
            container.get("workarounds").get(0).get("value").asText());
        assertEquals("Upgrade to XWiki 17.10.9 or 18.4.0.", container.get("solutions").get(0).get("value").asText());
        assertEquals("The Release Application must be installed.",
            container.get("configurations").get(0).get("value").asText());
        assertValidRecord(container);
    }

    @Test
    void exportDisclosedAdvisoryWithoutPublicPage() throws Exception
    {
        SecurityAdvisory advisory = CveTestAdvisories.completeAdvisory().setState(SecurityAdvisory.State.DISCLOSED);

        JsonNode container = this.objectMapper.readTree(this.exporter.export(advisory));

        assertEquals(3, container.get("references").size());
    }

    @Test
    void exportAdvisoryNotReady()
    {
        SecurityAdvisory advisory = new SecurityAdvisory(CveTestAdvisories.REFERENCE);
        when(this.readinessChecker.check(advisory)).thenReturn(List.of(
            new CveReadinessProblem("missingCveId", List.of()), new CveReadinessProblem("missingPatch", List.of())));

        SecurityAdvisoryException exception =
            assertThrows(SecurityAdvisoryException.class, () -> this.exporter.export(advisory));
        assertEquals("The advisory [xwiki:SecurityAdvisoryApplication.SecurityEntries.GHSA-xphf-hcp7-63w5] is not "
            + "ready for its CVE record: missingCveId, missingPatch", exception.getMessage());
    }
}
