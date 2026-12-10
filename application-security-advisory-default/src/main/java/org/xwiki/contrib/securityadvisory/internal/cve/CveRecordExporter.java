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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.AdvisoryReference;
import org.xwiki.contrib.securityadvisory.Credit;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.Weakness;
import org.xwiki.contrib.securityadvisory.internal.DisclosedAdvisoryPublisher;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.security.authorization.AuthorizationManager;
import org.xwiki.security.authorization.Right;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;

import jakarta.inject.Inject;
import jakarta.inject.Provider;
import jakarta.inject.Singleton;

/**
 * Export a security advisory as its CVE record: the CNA container of the CVE JSON record format, the part a CNA
 * submits to CVE Services. The container doesn't hold the provider metadata, which CVE Services fills.
 *
 * @version $Id$
 * @since 2.3.4
 */
@Component(roles = CveRecordExporter.class)
@Singleton
public class CveRecordExporter
{
    private static final String LANG = "lang";

    private static final String ENGLISH = "en";

    private static final String VALUE = "value";

    private static final String URL = "url";

    private static final String NAME = "name";

    private static final String TAGS = "tags";

    private static final String VERSION = "version";

    private static final String VENDOR_ADVISORY = "vendor-advisory";

    private static final String DESCRIPTIONS = "descriptions";

    private static final String TYPE = "type";

    private static final String AFFECTED = "affected";

    private final ObjectMapper objectMapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    @Inject
    private CveReadinessChecker readinessChecker;

    @Inject
    private PackageRepositoryFinder packageRepositoryFinder;

    @Inject
    private SecurityAdvisoryConfiguration configuration;

    @Inject
    private DisclosedAdvisoryPublisher disclosedAdvisoryPublisher;

    @Inject
    private AuthorizationManager authorizationManager;

    @Inject
    private Provider<XWikiContext> contextProvider;

    @Inject
    private Logger logger;

    /**
     * @param advisory the advisory to export
     * @return the JSON of the CNA container of the CVE record of the advisory
     * @throws SecurityAdvisoryException if the advisory isn't ready for its CVE record, see
     *     {@link CveReadinessChecker#check(SecurityAdvisory)}
     */
    public String export(SecurityAdvisory advisory) throws SecurityAdvisoryException
    {
        List<CveReadinessProblem> problems = this.readinessChecker.check(advisory);
        if (!problems.isEmpty()) {
            throw new SecurityAdvisoryException(String.format("The advisory [%s] is not ready for its CVE record: %s",
                advisory.getHolderReference(),
                problems.stream().map(CveReadinessProblem::key).collect(Collectors.joining(", "))));
        }

        ObjectNode container = this.objectMapper.createObjectNode();
        if (StringUtils.isNotBlank(advisory.getTitle())) {
            container.put("title", text(advisory.getTitle()));
        }
        addTexts(container.putArray(DESCRIPTIONS), advisory.getCveDescription());
        addAffected(container.putArray(AFFECTED), advisory);
        addProblemTypes(container.putArray("problemTypes"), advisory.getWeaknesses());
        addReferences(container.putArray("references"), advisory);
        addMetrics(container.putArray("metrics"), advisory);
        addCredits(container, advisory.getCredits());
        addOptionalTexts(container, "configurations", advisory.getConfiguration());
        addOptionalTexts(container, "workarounds", advisory.getWorkaround());
        addOptionalTexts(container, "solutions", advisory.getSolution());
        try {
            return this.objectMapper.writeValueAsString(container);
        } catch (JsonProcessingException e) {
            throw new SecurityAdvisoryException("Error while writing the CVE record", e);
        }
    }

    private void addAffected(ArrayNode affected, SecurityAdvisory advisory)
    {
        for (ImpactedPackage impactedPackage : advisory.getVulnerablePackages()) {
            String ecosystem = impactedPackage.ecosystem().toLowerCase(Locale.ROOT);
            String packageName = impactedPackage.packageName().trim();
            ObjectNode product = affected.addObject();
            product.put("vendor", this.configuration.getCveVendor());
            product.put("product", StringUtils.defaultIfBlank(advisory.getProduct(), packageName));
            product.put("packageName", packageName);
            product.put("packageURL", String.format("pkg:%s/%s", ecosystem, packageName.replace(':', '/')));
            this.packageRepositoryFinder.find(impactedPackage)
                .ifPresent(repository -> product.put("collectionURL", repository));
            product.put("repo", advisory.getSourceRepository().trim());
            product.put("defaultStatus", "unaffected");
            ArrayNode versions = product.putArray("versions");
            // The readiness check has already reported the ranges that cannot be converted.
            for (CveVersionRange range : CveVersionRangeConverter.convert(impactedPackage, new ArrayList<>())) {
                ObjectNode version = versions.addObject();
                version.put(VERSION, range.version());
                version.put("status", AFFECTED);
                version.put("versionType", ecosystem);
                if (range.lessThan() != null) {
                    version.put("lessThan", range.lessThan());
                } else if (range.lessThanOrEqual() != null) {
                    version.put("lessThanOrEqual", range.lessThanOrEqual());
                }
            }
        }
    }

    private void addProblemTypes(ArrayNode problemTypes, List<Weakness> weaknesses)
    {
        for (Weakness weakness : weaknesses) {
            if (StringUtils.isNotBlank(weakness.id())) {
                String cweId = weakness.id().trim();
                ObjectNode description = problemTypes.addObject().putArray(DESCRIPTIONS).addObject();
                description.put(LANG, ENGLISH);
                description.put(TYPE, "CWE");
                description.put("cweId", cweId);
                description.put("description", StringUtils.isBlank(weakness.name()) ? cweId
                    : String.format("%s: %s", cweId, text(weakness.name())));
            }
        }
    }

    private void addReferences(ArrayNode references, SecurityAdvisory advisory)
    {
        Set<String> urls = new LinkedHashSet<>();
        addReference(references, urls, advisory.getAdvisoryLink(), null, VENDOR_ADVISORY);
        getPublicPageURL(advisory).ifPresent(url -> addReference(references, urls, url, null, VENDOR_ADVISORY));
        for (AdvisoryReference reference : advisory.getReferences()) {
            switch (reference.kind()) {
                case PATCH -> addReference(references, urls, reference.url(), null, "patch");
                case ISSUE -> addReference(references, urls, reference.url(), null, "issue-tracking");
                default -> addReference(references, urls, reference.url(), reference.name(), null);
            }
        }
    }

    private void addReference(ArrayNode references, Set<String> urls, String url, String name, String tag)
    {
        if (StringUtils.isNotBlank(url) && urls.add(url.trim())) {
            ObjectNode reference = references.addObject();
            reference.put(URL, url.trim());
            if (StringUtils.isNotBlank(name)) {
                reference.put(NAME, text(name));
            }
            if (tag != null) {
                reference.putArray(TAGS).add(tag);
            }
        }
    }

    /**
     * The public page is a reference only once the advisory is disclosed, and only if anyone can view it.
     */
    private Optional<String> getPublicPageURL(SecurityAdvisory advisory)
    {
        if (advisory.getState() != SecurityAdvisory.State.DISCLOSED) {
            return Optional.empty();
        }
        DocumentReference holderReference = advisory.getHolderReference();
        DocumentReference publicReference = this.disclosedAdvisoryPublisher.isInPublicDataSpace(holderReference)
            ? holderReference : this.disclosedAdvisoryPublisher.getPublicReference(holderReference);
        XWikiContext context = this.contextProvider.get();
        try {
            if (context.getWiki().exists(publicReference, context)
                && this.authorizationManager.hasAccess(Right.VIEW, null, publicReference))
            {
                return Optional.of(context.getWiki().getExternalURL(publicReference, "view", null, null, context));
            }
        } catch (XWikiException e) {
            this.logger.warn("Failed to check the public page [{}] of the advisory: [{}].", publicReference,
                e.getMessage());
        }
        return Optional.empty();
    }

    private void addMetrics(ArrayNode metrics, SecurityAdvisory advisory)
    {
        CvssMetric metric = CvssMetric.of(advisory.getSeverity()).orElseThrow();
        ObjectNode metricNode = metrics.addObject();
        metricNode.put("format", "CVSS");
        ObjectNode cvss = metricNode.putObject(metric.key());
        cvss.put(VERSION, metric.version());
        cvss.put("vectorString", metric.vector());
        cvss.put("baseScore", metric.baseScore());
        cvss.put("baseSeverity", metric.baseSeverity());
    }

    private void addCredits(ObjectNode container, List<Credit> credits)
    {
        List<Credit> namedCredits = credits.stream().filter(credit -> StringUtils.isNotBlank(credit.name())).toList();
        if (!namedCredits.isEmpty()) {
            ArrayNode creditsNode = container.putArray("credits");
            for (Credit credit : namedCredits) {
                ObjectNode creditNode = creditsNode.addObject();
                creditNode.put(LANG, ENGLISH);
                creditNode.put(VALUE, text(credit.name()));
                if (StringUtils.isNotBlank(credit.type())) {
                    creditNode.put(TYPE, credit.type());
                }
            }
        }
    }

    private void addOptionalTexts(ObjectNode container, String field, String value)
    {
        if (StringUtils.isNotBlank(value)) {
            addTexts(container.putArray(field), value);
        }
    }

    private void addTexts(ArrayNode texts, String value)
    {
        ObjectNode text = texts.addObject();
        text.put(LANG, ENGLISH);
        text.put(VALUE, text(value));
    }

    /**
     * cve.org shows the texts as typed: a non-breaking space is replaced by a plain one, and the text is trimmed.
     */
    private static String text(String value)
    {
        return value.replace(' ', ' ').trim();
    }
}
