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
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.Credit;
import org.xwiki.contrib.securityadvisory.ExternalUser;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoriesManager;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.Weakness;
import org.xwiki.contrib.securityadvisory.github.Advisory;
import org.xwiki.contrib.securityadvisory.github.CVSSSeverity;
import org.xwiki.contrib.securityadvisory.github.GithubCredit;
import org.xwiki.contrib.securityadvisory.github.GithubUser;
import org.xwiki.contrib.securityadvisory.github.PackageVulnerability;
import org.xwiki.contrib.securityadvisory.github.GithubState;
import org.xwiki.model.reference.DocumentReference;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.json.JsonMapper;

/**
 * Utility component for deserializing information from Github JSON.
 *
 * @version $Id$
 * @since 2.0
 */
@Component(roles = GithubAdvisoryDeserializer.class)
@Singleton
public class GithubAdvisoryDeserializer
{
    /**
     * Hint of the external system of the users involved in the advisories imported from GitHub.
     */
    public static final String EXTERNAL_SYSTEM_HINT = "github";

    /**
     * Prefix of the name of a credit whose display name still has to be resolved: the rest of the name is the login of
     * the credited GitHub user.
     */
    static final String LOGIN_PREFIX = "@";

    private static final String LOWER_INCLUSIVE = ">=";

    private static final String LOWER_EXCLUSIVE = ">";

    private static final String UPPER_INCLUSIVE = "<=";

    private static final String UPPER_EXCLUSIVE = "<";

    private static final String OPEN_UPPER_MAVEN_BOUND = ",)";

    private static final String OPEN_LOWER_MAVEN_BOUND = "(,";
    private static final String LIST_SEPARATOR = ",";
    private static final String GITHUB_URL = "https://github.com/";
    private static final String SLASH = "/";

    private static final String ACCEPTED_CREDIT = "accepted";

    private static final String ADVISORIES_PATH = "/security/advisories/";

    @Inject
    private Logger logger;

    @Inject
    private SecurityAdvisoryConfiguration securityAdvisoryConfiguration;

    @Inject
    private SecurityAdvisoriesManager securityAdvisoriesManager;

    private ObjectMapper objectMapper;

    /**
     * Default constructor.
     */
    public GithubAdvisoryDeserializer()
    {
        this.objectMapper = JsonMapper.builder()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .configure(MapperFeature.ACCEPT_CASE_INSENSITIVE_ENUMS, true)
            .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
            .build();
    }

    /**
     * Process the answer retrieved from Github API to parse it and populate the given list of advisories.
     * Note that only the advisories updated after the given limit date will be processed, and the method returns
     * {@code true} if that date is reached.
     *
     * @param limitDate the limit date the advisories should be retrieved for.
     * @param response the response from Github API.
     * @param uniqueAdvisory {@code true} if the query is about a single advisory, {@code false} if it's about an
     * array of advisories
     * @param securityAdvisories the list of advisories to populate.
     * @return {@code true} if the limit date was reached while processing the advisories (i.e. some advisories were
     * ignored), {@code false} otherwise.
     * @throws SecurityAdvisoryException in case of problem for parsing the advisories.
     */
    public boolean processGithubResponse(Date limitDate, String response, boolean uniqueAdvisory,
        List<SecurityAdvisory> securityAdvisories) throws SecurityAdvisoryException
    {
        boolean limitDateReached = false;
        try {
            if (uniqueAdvisory) {
                Advisory advisory = this.objectMapper.readValue(response, Advisory.class);
                SecurityAdvisory securityAdvisory = processGithubAdvisory(advisory);
                if (securityAdvisory != null) {
                    securityAdvisories.add(securityAdvisory);
                }
            } else {
                Advisory[] advisories = this.objectMapper.readValue(response, Advisory[].class);
                for (Advisory advisory : advisories) {
                    if (limitDate == null || advisory.updatedAt().after(limitDate)) {
                        SecurityAdvisory securityAdvisory = processGithubAdvisory(advisory);
                        if (securityAdvisory != null) {
                            securityAdvisories.add(securityAdvisory);
                        }
                    } else {
                        limitDateReached = true;
                        break;
                    }
                }
            }
        } catch (JsonProcessingException e) {
            throw new SecurityAdvisoryException("Error while processing JSON response", e);
        }
        return limitDateReached;
    }

    private String findProductFromAdvisoryURL(String advisoryURL) throws SecurityAdvisoryException
    {
        if (!advisoryURL.startsWith(GITHUB_URL)) {
            throw new SecurityAdvisoryException("Invalid advisory URL: " + advisoryURL);
        }
        String slugUrl = advisoryURL.substring(GITHUB_URL.length() + 1);
        String repo = slugUrl.substring(0, slugUrl.indexOf(SLASH));
        slugUrl = slugUrl.substring(repo.length() + 1);
        return slugUrl.substring(0, slugUrl.indexOf(SLASH));
    }

    private SecurityAdvisory processGithubAdvisory(Advisory githubAdvisory)
        throws SecurityAdvisoryException
    {
        GithubState state = githubAdvisory.state();
        if (StringUtils.isBlank(githubAdvisory.ghsaId())) {
            this.logger.warn("Missing ghsa ID on retrieved githubAdvisory, this will be skipped.");
            return null;
        } else if (state != GithubState.DRAFT && state != GithubState.PUBLISHED) {
            this.logger.info("Ignoring advisory [{}] as it's state is neither draft or published.",
                githubAdvisory.htmlUrl());
            return null;
        }
        boolean isPublished = state == GithubState.PUBLISHED;
        SecurityAdvisory advisory = loadAdvisory(githubAdvisory, isPublished);
        advisory
            .setAdvisoryLink(githubAdvisory.htmlUrl())
            .setAuthor(this.securityAdvisoryConfiguration.getAdvisoryImporterUser())
            .setTitle(githubAdvisory.summary())
            .setContent(githubAdvisory.description())
            .setProduct(findProductFromAdvisoryURL(githubAdvisory.htmlUrl()))
            .setState(isPublished ? SecurityAdvisory.State.DISCLOSED : SecurityAdvisory.State.DRAFT)
            .setComputeEmbargoDate(!isPublished)
            .setExternalUsers(getExternalUsers(githubAdvisory))
            .setSourceRepository(StringUtils.substringBefore(githubAdvisory.htmlUrl(), ADVISORIES_PATH))
            .setWeaknesses(getWeaknesses(githubAdvisory))
            .setCredits(getCredits(githubAdvisory));

        if (githubAdvisory.cvssSeverities() != null) {
            CVSSSeverity severity = (githubAdvisory.cvssSeverities().cvssV4().vectorString() != null)
                ? githubAdvisory.cvssSeverities().cvssV4() : githubAdvisory.cvssSeverities().cvssV3();
            advisory
                .setSeverity(severity.vectorString())
                .setCvssScore(severity.score());
        }
        if (githubAdvisory.vulnerabilities() != null) {
            handlePackages(githubAdvisory, advisory);
        }
        if (githubAdvisory.cveId() != null) {
            advisory.setCveId(githubAdvisory.cveId());
        }
        return advisory;
    }

    /**
     * List the GitHub users involved in the advisory by order of priority for being its assignee: the author first
     * since they created the advisory, then the publisher, then the collaborators. The author can be an external
     * reporter, when the advisory comes from a private vulnerability report: they won't be mapped to an XWiki user, so
     * a collaborator from the team will be picked instead.
     */
    private List<ExternalUser> getExternalUsers(Advisory githubAdvisory)
    {
        List<GithubUser> githubUsers = new ArrayList<>();
        githubUsers.add(githubAdvisory.author());
        githubUsers.add(githubAdvisory.publisher());
        if (githubAdvisory.collaboratingUsers() != null) {
            githubUsers.addAll(githubAdvisory.collaboratingUsers());
        }

        // The same user is often both the author and the publisher: keep only their first occurrence.
        Map<Long, ExternalUser> externalUsers = new LinkedHashMap<>();
        for (GithubUser githubUser : githubUsers) {
            if (githubUser != null && githubUser.id() > 0) {
                externalUsers.putIfAbsent(githubUser.id(),
                    new ExternalUser(EXTERNAL_SYSTEM_HINT, String.valueOf(githubUser.id()), githubUser.login()));
            }
        }
        return new ArrayList<>(externalUsers.values());
    }

    private void handlePackages(Advisory githubAdvisory, SecurityAdvisory advisory)
    {
        List<ImpactedPackage> impactedPackages = new ArrayList<>();
        for (PackageVulnerability vulnerability : githubAdvisory.vulnerabilities()) {
            impactedPackages.add(getOrBuildImpactedPackage(vulnerability, advisory.getVulnerablePackages()));
        }
        advisory.setVulnerablePackages(impactedPackages);
    }

    private ImpactedPackage getOrBuildImpactedPackage(PackageVulnerability vulnerability,
        List<ImpactedPackage> impactedPackages)
    {
        ImpactedPackage matchingPackage = null;
        for (ImpactedPackage impactedPackage : impactedPackages) {
            if (
                Objects.equals(impactedPackage.ecosystem(), vulnerability.vulnerablePackage().ecosystem())
                    && Objects.equals(impactedPackage.packageName(), vulnerability.vulnerablePackage().name())
                    && Objects.equals(impactedPackage.patchedVersions(), getPatchedVersions(vulnerability))
            ) {
                matchingPackage = impactedPackage;
                break;
            }
        }
        Optional<Date> optionalDate = Optional.empty();
        List<String> releasedVersions = new ArrayList<>();
        if (matchingPackage != null) {
            optionalDate = matchingPackage.dateOfLatestRelease();
            releasedVersions = matchingPackage.releasedVersions();
        }
        return new ImpactedPackage(
            vulnerability.vulnerablePackage().ecosystem(),
            vulnerability.vulnerablePackage().name(),
            getRangeVersions(vulnerability),
            getPatchedVersions(vulnerability),
            releasedVersions,
            optionalDate
        );
    }

    private SecurityAdvisory loadAdvisory(Advisory githubAdvisory, boolean isPublished)
        throws SecurityAdvisoryException
    {
        Optional<SecurityAdvisory> existingAdvisoryOpt =
            this.securityAdvisoriesManager.findExistingAdvisory(githubAdvisory.htmlUrl());

        // An advisory already published on GitHub is public: it doesn't need to go through the security data space.
        return existingAdvisoryOpt.orElseGet(() ->
            new SecurityAdvisory(new DocumentReference(githubAdvisory.ghsaId(), isPublished
                ? this.securityAdvisoryConfiguration.getPublicDataSpace()
                : this.securityAdvisoryConfiguration.getSecurityDataSpace())));
    }

    private List<String> getPatchedVersions(PackageVulnerability vulnerability)
    {
        // GitHub returns no patched versions for a range that doesn't end with a fixed version.
        if (StringUtils.isBlank(vulnerability.patchedVersions())) {
            return List.of();
        }

        return Arrays.stream(StringUtils.split(vulnerability.patchedVersions(), LIST_SEPARATOR))
            .map(String::trim)
            .toList();
    }

    private List<String> getRangeVersions(PackageVulnerability vulnerability)
    {
        String range = vulnerability.vulnerableVersionRange();
        if (StringUtils.isBlank(range)) {
            return Collections.emptyList();
        }

        List<String> result = new ArrayList<>();
        String[] parts = StringUtils.split(range, ',');

        int i = 0;
        while (i < parts.length) {
            String current = parts[i].trim();
            if (isLowerBound(current) && i + 1 < parts.length && isUpperBound(parts[i + 1].trim())) {
                // Combine them
                result.add(convertToMaven(current, parts[i + 1].trim()));
                i += 2;
            } else {
                // Single bound
                result.add(convertSingleToMaven(current.trim()));
                i++;
            }
        }
        return result;
    }

    private boolean isLowerBound(String s)
    {
        return  s.startsWith(LOWER_INCLUSIVE) || s.startsWith(LOWER_EXCLUSIVE);
    }

    private boolean isUpperBound(String s)
    {
        return s.startsWith(UPPER_INCLUSIVE) || s.startsWith(UPPER_EXCLUSIVE);
    }

    private String convertSingleToMaven(String bound)
    {
        String result;
        if (bound.startsWith(LOWER_INCLUSIVE)) {
            result = '[' + bound.substring(2).trim() + OPEN_UPPER_MAVEN_BOUND;
        } else if (bound.startsWith(LOWER_EXCLUSIVE)) {
            result = '(' + bound.substring(1).trim() + OPEN_UPPER_MAVEN_BOUND;
        } else if (bound.startsWith(UPPER_INCLUSIVE)) {
            result = OPEN_LOWER_MAVEN_BOUND + bound.substring(2).trim() + ']';
        } else if (bound.startsWith(UPPER_EXCLUSIVE)) {
            result = OPEN_LOWER_MAVEN_BOUND + bound.substring(1).trim() + ')';
        } else if (bound.startsWith("=")) {
            result = '[' + bound.substring(1).trim() + ']';
        } else {
            // If no operator is present, keep it as is.
            result = bound;
        }
        return result;
    }

    private String convertToMaven(String lowerOrSingle, String upper)
    {
        String lowerPart = lowerOrSingle.trim();
        String upperPart = upper.trim();

        boolean isLowerInclusive = lowerPart.startsWith(LOWER_INCLUSIVE);
        char left = isLowerInclusive ? '[' : '(';
        String lowerVersion =
            isLowerInclusive ? lowerPart.substring(2).trim() : lowerPart.substring(1).trim();

        boolean isUpperInclusive = upperPart.startsWith(UPPER_INCLUSIVE);
        char right = isUpperInclusive ? ']' : ')';
        String upperVersion =
            isUpperInclusive ? upperPart.substring(2).trim() : upperPart.substring(1).trim();

        return left + lowerVersion + LIST_SEPARATOR + upperVersion + right;
    }

    private List<Weakness> getWeaknesses(Advisory githubAdvisory)
    {
        if (githubAdvisory.cwes() == null) {
            return List.of();
        }
        return githubAdvisory.cwes().stream()
            .filter(cwe -> cwe != null && StringUtils.isNotBlank(cwe.cweId()))
            .map(cwe -> new Weakness(cwe.cweId(), cwe.name()))
            .toList();
    }

    /**
     * Only the accepted credits are shown in the GitHub advisory. Their name is the login of the credited user prefixed
     * by {@link #LOGIN_PREFIX}, until the importer resolves their display name.
     */
    private List<Credit> getCredits(Advisory githubAdvisory)
    {
        if (githubAdvisory.creditsDetailed() == null) {
            return List.of();
        }
        List<Credit> credits = new ArrayList<>();
        for (GithubCredit credit : githubAdvisory.creditsDetailed()) {
            if (credit != null && credit.user() != null && StringUtils.isNotBlank(credit.user().login())
                && ACCEPTED_CREDIT.equals(credit.state()))
            {
                // GitHub writes the credit types with an underscore, e.g. remediation_developer, where the CVE record
                // format uses a space.
                credits.add(new Credit(LOGIN_PREFIX + credit.user().login(),
                    StringUtils.replace(credit.type(), "_", " ")));
            }
        }
        return credits;
    }

    /**
     * @param response the JSON of a GitHub user, as returned by the GitHub REST API
     * @return the display name of the user, or {@code null} if they don't have one
     * @throws SecurityAdvisoryException if the JSON cannot be read
     */
    public String getUserDisplayName(String response) throws SecurityAdvisoryException
    {
        try {
            return StringUtils.trimToNull(this.objectMapper.readTree(response).path("name").asText(null));
        } catch (JsonProcessingException e) {
            throw new SecurityAdvisoryException("Error while processing the JSON of a GitHub user", e);
        }
    }
}
