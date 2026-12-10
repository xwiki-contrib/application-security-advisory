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
package org.xwiki.contrib.securityadvisory.internal.github;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.xwiki.contrib.securityadvisory.Credit;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.test.LogLevel;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.LogCaptureExtension;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link GithubImporter}.
 *
 * @version $Id$
 */
@ComponentTest
@ComponentList(GithubAdvisoryDeserializer.class)
class GithubImporterTest
{
    private static final String REPOSITORY = "xwiki/xwiki-platform";

    private static final String TOKEN = "token";

    private static final String FIRST_PAGE = "https://api.github.com/repos/xwiki/xwiki-platform/security-advisories"
        + "?sort=updated&direction=desc&per_page=100";

    private static final String SECOND_PAGE =
        "https://api.github.com/repositories/1/security-advisories?sort=updated&direction=desc&per_page=100&after=2";

    private static final String THIRD_PAGE =
        "https://api.github.com/repositories/1/security-advisories?sort=updated&direction=desc&per_page=100&after=3";

    @InjectMockComponents
    private GithubImporter importer;

    @MockComponent
    private GithubApiClient githubApiClient;

    @MockComponent
    private GithubTokenManager githubTokenManager;

    @MockComponent
    private SecurityAdvisoryConfiguration configuration;

    @MockComponent
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    @RegisterExtension
    private LogCaptureExtension logCapture = new LogCaptureExtension(LogLevel.WARN);

    @BeforeEach
    void setUp() throws SecurityAdvisoryException
    {
        when(this.configuration.getGithubRepositories()).thenReturn(List.of(REPOSITORY));
        when(this.configuration.getPublicDataSpace()).thenReturn(new SpaceReference("xwiki", "Security", "Public"));
        when(this.githubTokenManager.getTokens()).thenReturn(Map.of("xwiki", TOKEN));
        when(this.githubTokenManager.getTokenFromRepository(any(), anyString())).thenReturn(TOKEN);
    }

    @Test
    void importAdvisoriesFromAllPages() throws SecurityAdvisoryException
    {
        when(this.githubApiClient.get(FIRST_PAGE, TOKEN)).thenReturn(new GithubResponse(
            page(advisory("GHSA-0001", "2026-09-20T08:37:00Z"), advisory("GHSA-0002", "2026-09-20T08:30:00Z")),
            SECOND_PAGE));
        when(this.githubApiClient.get(SECOND_PAGE, TOKEN)).thenReturn(
            new GithubResponse(page(advisory("GHSA-0003", "2026-09-20T08:18:00Z")), null));

        List<SecurityAdvisory> advisories = this.importer.importAdvisories(null);

        assertEquals(List.of("GHSA-0001", "GHSA-0002", "GHSA-0003"), getIds(advisories));
    }

    @Test
    void importAdvisoriesUntilLimitDate() throws SecurityAdvisoryException
    {
        when(this.githubApiClient.get(FIRST_PAGE, TOKEN)).thenReturn(new GithubResponse(
            page(advisory("GHSA-0001", "2026-09-20T08:37:00Z")), SECOND_PAGE));
        when(this.githubApiClient.get(SECOND_PAGE, TOKEN)).thenReturn(new GithubResponse(
            page(advisory("GHSA-0002", "2026-09-20T08:30:00Z"), advisory("GHSA-0003", "2026-09-19T10:00:00Z")),
            THIRD_PAGE));

        List<SecurityAdvisory> advisories =
            this.importer.importAdvisories(Date.from(Instant.parse("2026-09-20T00:00:00Z")));

        assertEquals(List.of("GHSA-0001", "GHSA-0002"), getIds(advisories));
        // The advisories are sorted by update date: the next pages only hold advisories older than the limit date.
        verify(this.githubApiClient, never()).get(THIRD_PAGE, TOKEN);
    }

    @Test
    void importAdvisory() throws SecurityAdvisoryException
    {
        when(this.githubApiClient.get(
            "https://api.github.com/repos/xwiki/xwiki-platform/security-advisories/GHSA-0001", TOKEN))
            .thenReturn(new GithubResponse(advisory("GHSA-0001", "2026-09-20T08:37:00Z"), null));

        SecurityAdvisory advisory =
            this.importer.importAdvisory("https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-0001");

        assertEquals("GHSA-0001", advisory.getHolderReference().getName());
    }

    private static List<String> getIds(List<SecurityAdvisory> advisories)
    {
        return advisories.stream().map(advisory -> advisory.getHolderReference().getName()).toList();
    }

    private static String page(String... advisories)
    {
        return "[" + String.join(",", advisories) + "]";
    }

    @Test
    void importAdvisoryResolvesTheDisplayNamesOfTheCredits() throws SecurityAdvisoryException
    {
        String credits = "\"credits_detailed\": ["
            + credit("ciaens", "finder") + "," + credit("nobody", "reporter") + "," + credit("broken", "analyst") + "]";
        when(this.githubApiClient.get(FIRST_PAGE, TOKEN)).thenReturn(new GithubResponse(
            page(advisory("GHSA-0001", "2026-09-20T08:37:00Z", credits),
                advisory("GHSA-0002", "2026-09-20T08:30:00Z", credits)), null));
        when(this.githubApiClient.get("https://api.github.com/users/ciaens", TOKEN))
            .thenReturn(new GithubResponse("{\"login\": \"ciaens\", \"name\": \"Clément Christiaens\"}", null));
        when(this.githubApiClient.get("https://api.github.com/users/nobody", TOKEN))
            .thenReturn(new GithubResponse("{\"login\": \"nobody\", \"name\": null}", null));
        when(this.githubApiClient.get("https://api.github.com/users/broken", TOKEN))
            .thenThrow(new SecurityAdvisoryException("Unreachable"));

        List<SecurityAdvisory> advisories = this.importer.importAdvisories(null);

        List<Credit> expected = List.of(new Credit("Clément Christiaens", "finder"), new Credit("@nobody", "reporter"),
            new Credit("@broken", "analyst"));
        assertEquals(expected, advisories.get(0).getCredits());
        assertEquals(expected, advisories.get(1).getCredits());
        // The display name of a user is only asked once per import.
        verify(this.githubApiClient).get("https://api.github.com/users/ciaens", TOKEN);
        assertEquals("Failed to get the display name of the GitHub user [broken]: [Unreachable].",
            this.logCapture.getMessage(0));
    }

    private static String credit(String login, String type)
    {
        return "{\"user\": {\"login\": \"" + login + "\", \"id\": 1}, \"type\": \"" + type
            + "\", \"state\": \"accepted\"}";
    }

    private static String advisory(String ghsaId, String updatedAt, String... extraFields)
    {
        return "{"
            + "\"ghsa_id\": \"" + ghsaId + "\","
            + "\"html_url\": \"https://github.com/xwiki/xwiki-platform/security/advisories/" + ghsaId + "\","
            + "\"state\": \"published\","
            + String.join("", List.of(extraFields).stream().map(field -> field + ',').toList())
            + "\"updated_at\": \"" + updatedAt + "\""
            + "}";
    }
}
