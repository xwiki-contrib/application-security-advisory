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

import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.AdvisoryImporter;
import org.xwiki.contrib.securityadvisory.Credit;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;

/**
 * Default implementation of advisory importer from Github.
 *
 * @version $Id$
 * @since 2.0
 */
@Component
@Singleton
public class GithubImporter implements AdvisoryImporter
{
    private static final String GITHUB_REPO_REST_API_ENDPOINT =
        "https://api.github.com/repos/%s/security-advisories";
    private static final String GITHUB_ORGA_REST_API_ENDPOINT = "https://api.github.com/orgs/%s/security-advisories";
    private static final String GITHUB_USER_REST_API_ENDPOINT = "https://api.github.com/users/%s";
    // GitHub returns at most 100 advisories per page: the importer follows the next pages until the limit date.
    private static final String GITHUB_REST_API_QUERIES = "?sort=updated&direction=desc&per_page=100";
    private static final Pattern ADVISORY_URL_PATTERN =
        Pattern.compile("^https://github\\.com/(?<repo>[\\S]+)/security/advisories/(?<ghsaId>[\\S]+)$");

    @Inject
    private GithubAdvisoryDeserializer deserializer;

    @Inject
    private SecurityAdvisoryConfiguration securityAdvisoryConfiguration;

    @Inject
    private GithubTokenManager githubTokenManager;

    @Inject
    private GithubApiClient githubApiClient;

    @Inject
    private Logger logger;

    @Override
    public List<SecurityAdvisory> importAdvisories(Date limitDate) throws SecurityAdvisoryException
    {
        List<SecurityAdvisory> advisories = new ArrayList<>();
        List<String> githubRepositories = this.securityAdvisoryConfiguration.getGithubRepositories();
        Map<String, String> tokens = this.githubTokenManager.getTokens();
        for (String githubRepository : githubRepositories) {
            String githubImporterToken;
            try {
                githubImporterToken = this.githubTokenManager.getTokenFromRepository(tokens, githubRepository);
            } catch (SecurityAdvisoryException e) {
                this.logger.error("No token found for repository [{}]. Skipping.", githubRepository, e);
                continue;
            }
            String firstQuery = (githubRepository.contains("/"))
                ? String.format(GITHUB_REPO_REST_API_ENDPOINT + GITHUB_REST_API_QUERIES, githubRepository)
                : String.format(GITHUB_ORGA_REST_API_ENDPOINT + GITHUB_REST_API_QUERIES, githubRepository);
            int firstAdvisory = advisories.size();
            importPages(firstQuery, limitDate, githubImporterToken, advisories);
            resolveCreditNames(advisories.subList(firstAdvisory, advisories.size()), githubImporterToken,
                new HashMap<>());
        }
        return advisories;
    }

    @Override
    public SecurityAdvisory importAdvisory(String advisoryUrl) throws SecurityAdvisoryException
    {
        Matcher matcher = ADVISORY_URL_PATTERN.matcher(advisoryUrl);
        Map<String, String> tokens = this.githubTokenManager.getTokens();
        if (matcher.matches()) {
            String repo = matcher.group("repo");
            String ghsaId = matcher.group("ghsaId");
            String githubImporterToken = this.githubTokenManager.getTokenFromRepository(tokens, repo);
            String query = String.format(GITHUB_REPO_REST_API_ENDPOINT + "/%s", repo, ghsaId);
            List<SecurityAdvisory> result = new ArrayList<>();
            GithubResponse response = this.githubApiClient.get(query, githubImporterToken);
            this.deserializer.processGithubResponse(null, response.content(), true, result);
            resolveCreditNames(result, githubImporterToken, new HashMap<>());
            if (!result.isEmpty()) {
                return result.get(0);
            } else {
                throw new SecurityAdvisoryException("No matching advisory found for " + advisoryUrl);
            }
        } else {
            throw new SecurityAdvisoryException(String.format("[%s] is not recognized as a Github advisory URL.",
                advisoryUrl));
        }
    }

    private void importPages(String firstPage, Date limitDate, String token, List<SecurityAdvisory> advisories)
        throws SecurityAdvisoryException
    {
        String page = firstPage;
        boolean limitDateReached = false;
        while (page != null && !limitDateReached) {
            GithubResponse response = this.githubApiClient.get(page, token);
            limitDateReached =
                this.deserializer.processGithubResponse(limitDate, response.content(), false, advisories);
            page = response.nextPage();
        }
    }

    /**
     * Replace the login of each credited user by their display name, if they have one, or else by their login prefixed
     * by {@code @}. A failure to get the display name of a user keeps their login: it must not stop the import.
     *
     * @param advisories the imported advisories
     * @param token the token to use to call the GitHub REST API
     * @param displayNames the display names already resolved, by login
     */
    private void resolveCreditNames(List<SecurityAdvisory> advisories, String token,
        Map<String, String> displayNames)
    {
        for (SecurityAdvisory advisory : advisories) {
            List<Credit> credits = new ArrayList<>();
            for (Credit credit : advisory.getCredits()) {
                String name = credit.name();
                if (name.startsWith(GithubAdvisoryDeserializer.LOGIN_PREFIX)) {
                    String login = name.substring(GithubAdvisoryDeserializer.LOGIN_PREFIX.length());
                    name = displayNames.computeIfAbsent(login, key -> getDisplayName(key, token));
                }
                credits.add(new Credit(name, credit.type()));
            }
            advisory.setCredits(credits);
        }
    }

    private String getDisplayName(String login, String token)
    {
        String name = null;
        try {
            name = this.deserializer.getUserDisplayName(
                this.githubApiClient.get(String.format(GITHUB_USER_REST_API_ENDPOINT, login), token).content());
        } catch (SecurityAdvisoryException e) {
            this.logger.warn("Failed to get the display name of the GitHub user [{}]: [{}].", login,
                e.getMessage());
        }
        return (name != null) ? name : GithubAdvisoryDeserializer.LOGIN_PREFIX + login;
    }
}
