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
package org.xwiki.contrib.securityadvisory.internal;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.commons.lang3.StringUtils;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.query.Query;
import org.xwiki.query.QueryException;
import org.xwiki.query.QueryManager;

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

/**
 * Identify the GitHub advisory held by each security entry, to find the entries that hold the same advisory and the
 * entries that cannot be matched with their advisory.
 * <p>
 * An entry is identified by the GHSA identifier found in its advisory link or, when its link doesn't hold one, in its
 * page name, since imported entries are named after their GHSA identifier. Only the active entries are considered: a
 * published original redirects to its published page, which holds the same advisory and is the one that is kept up to
 * date. An entry and the page it's published to share the same name, one of them being in the public data space: they
 * are never reported as duplicates of each other, even when the redirect is missing because the publication failed
 * half-way.
 *
 * @version $Id$
 * @since 2.3.3
 */
@Component(roles = AdvisoryLinkChecker.class)
@Singleton
public class AdvisoryLinkChecker
{
    private static final String GHSA_ID_REGEX = "GHSA(?:-[a-z0-9]{4}){3}";

    /**
     * A link to a repository advisory, or to an advisory of the GitHub advisory database. The case, a trailing slash,
     * a query string and a fragment are tolerated since they don't change the advisory the link points to.
     */
    private static final Pattern ADVISORY_LINK_PATTERN = Pattern.compile(
        "^https?://(?:www\\.)?github\\.com/(?:[^/\\s]+/[^/\\s]+/security/)?advisories/(?<ghsaId>" + GHSA_ID_REGEX
            + ")/?(?:[?#]\\S*)?$",
        Pattern.CASE_INSENSITIVE);

    private static final Pattern GHSA_ID_PATTERN = Pattern.compile("^" + GHSA_ID_REGEX + "$", Pattern.CASE_INSENSITIVE);

    private static final String GHSA_PREFIX = "GHSA";

    private static final String ENTRIES_STATEMENT =
        "select doc.fullName, doc.title, obj.%s from Document doc, doc.object(%s) as obj";

    private static final String PUBLISHED_ORIGINALS_STATEMENT =
        "select doc.fullName from Document doc, doc.object(%s) as obj, doc.object(%s) as redirect";

    @Inject
    private QueryManager queryManager;

    @Inject
    private DocumentReferenceResolver<String> documentReferenceResolver;

    @Inject
    @Named("compactwiki")
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    @Inject
    private SecurityAdvisoryConfiguration configuration;

    /**
     * An active security entry, with the identifier of the advisory it holds if it can be found.
     *
     * @param reference the reference of the page holding the entry
     * @param title the title of the page
     * @param link the advisory link of the entry
     * @param ghsaId the normalized GHSA identifier of the advisory held by the entry, if any
     */
    private record Entry(DocumentReference reference, String title, String link, Optional<String> ghsaId)
    {
    }

    /**
     * @param link an advisory link
     * @return the GHSA identifier of the GitHub advisory the link points to, normalized as {@code GHSA-xxxx-xxxx-xxxx},
     *     or {@link Optional#empty()} if the link doesn't point to a GitHub advisory
     */
    public static Optional<String> getGhsaId(String link)
    {
        Optional<String> result = Optional.empty();
        if (link != null) {
            Matcher matcher = ADVISORY_LINK_PATTERN.matcher(link.trim());
            if (matcher.matches()) {
                result = Optional.of(normalize(matcher.group("ghsaId")));
            }
        }
        return result;
    }

    /**
     * @param link an advisory link
     * @return {@code true} if the link points to a GitHub advisory, so that the entry holding it can be matched with
     *     its advisory when importing it
     */
    public static boolean isAdvisoryLink(String link)
    {
        return getGhsaId(link).isPresent();
    }

    private static String normalize(String ghsaId)
    {
        return GHSA_PREFIX + ghsaId.substring(GHSA_PREFIX.length()).toLowerCase(Locale.ROOT);
    }

    private static Optional<String> getGhsaId(DocumentReference reference, String link)
    {
        Optional<String> result = getGhsaId(link);
        if (result.isEmpty() && GHSA_ID_PATTERN.matcher(reference.getName()).matches()) {
            result = Optional.of(normalize(reference.getName()));
        }
        return result;
    }

    /**
     * @param ghsaId the GHSA identifier of an advisory
     * @return the active entries holding this advisory
     * @throws SecurityAdvisoryException in case of problem to query the entries
     */
    public List<DocumentReference> getEntries(String ghsaId) throws SecurityAdvisoryException
    {
        List<DocumentReference> result = new ArrayList<>();
        if (ghsaId != null && GHSA_ID_PATTERN.matcher(ghsaId).matches()) {
            Optional<String> normalizedId = Optional.of(normalize(ghsaId));
            for (Entry entry : getActiveEntries()) {
                if (entry.ghsaId().equals(normalizedId)) {
                    result.add(entry.reference());
                }
            }
        }
        return result;
    }

    /**
     * @param entryReference the reference of a security entry
     * @return the other active entries holding the same advisory as the given entry, apart from the page it's
     *     published to, or an empty list if the advisory of the entry cannot be identified
     * @throws SecurityAdvisoryException in case of problem to query the entries
     */
    public List<DocumentReference> getDuplicates(DocumentReference entryReference) throws SecurityAdvisoryException
    {
        List<Entry> allEntries = getAllEntries();
        // The entry might not be active, e.g. a published original: it's identified by its own link then.
        Optional<String> ghsaId = allEntries.stream()
            .filter(entry -> entry.reference().equals(entryReference))
            .map(Entry::ghsaId)
            .findFirst()
            .orElse(Optional.empty());
        List<DocumentReference> result = new ArrayList<>();
        if (ghsaId.isPresent()) {
            for (Entry entry : filterActive(allEntries)) {
                if (entry.ghsaId().equals(ghsaId) && !isSameEntry(entry.reference(), entryReference)) {
                    result.add(entry.reference());
                }
            }
        }
        return result;
    }

    /**
     * @return the GHSA identifiers of the advisories held by several active entries, with these entries, ordered by
     *     identifier
     * @throws SecurityAdvisoryException in case of problem to query the entries
     */
    public Map<String, List<DocumentReference>> getDuplicatedAdvisories() throws SecurityAdvisoryException
    {
        Map<String, List<DocumentReference>> entriesById = new LinkedHashMap<>();
        getActiveEntries().stream()
            .filter(entry -> entry.ghsaId().isPresent())
            .sorted((first, second) -> first.ghsaId().get().compareTo(second.ghsaId().get()))
            .forEach(entry -> entriesById.computeIfAbsent(entry.ghsaId().get(), key -> new ArrayList<>())
                .add(entry.reference()));
        Map<String, List<DocumentReference>> result = new LinkedHashMap<>();
        entriesById.forEach((ghsaId, references) -> {
            if (hasDistinctEntries(references)) {
                result.put(ghsaId, references);
            }
        });
        return result;
    }

    /**
     * @return the active entries whose advisory link doesn't point to a GitHub advisory, including the entries without
     *     advisory link
     * @throws SecurityAdvisoryException in case of problem to query the entries
     */
    public List<DocumentReference> getEntriesWithoutAdvisoryLink() throws SecurityAdvisoryException
    {
        return getActiveEntries().stream()
            .filter(entry -> !isAdvisoryLink(entry.link()))
            .map(Entry::reference)
            .toList();
    }

    /**
     * Look for the entries that might hold the same advisory as the given entry although they cannot be matched with
     * it: the other active entries having the same title, when the advisory of one of the two entries cannot be
     * identified. Two entries whose advisories are both identified hold different advisories, even with the same title.
     *
     * @param reference the reference of the entry, which might not exist yet
     * @param title the title of the entry
     * @param link the advisory link of the entry
     * @return the active entries that might hold the same advisory as the given entry
     * @throws SecurityAdvisoryException in case of problem to query the entries
     */
    public List<DocumentReference> getLikelyDuplicates(DocumentReference reference, String title, String link)
        throws SecurityAdvisoryException
    {
        if (StringUtils.isBlank(title)) {
            return List.of();
        }
        boolean identified = getGhsaId(reference, link).isPresent();
        String normalizedTitle = StringUtils.normalizeSpace(title);
        return getActiveEntries().stream()
            .filter(entry -> !(identified && entry.ghsaId().isPresent()) && !isSameEntry(entry.reference(), reference)
                && StringUtils.equalsIgnoreCase(StringUtils.normalizeSpace(entry.title()), normalizedTitle))
            .map(Entry::reference)
            .toList();
    }

    /**
     * @return {@code true} if the given entries hold more than an entry and the page it's published to
     */
    private boolean hasDistinctEntries(List<DocumentReference> references)
    {
        for (DocumentReference reference : references) {
            for (DocumentReference other : references) {
                if (!isSameEntry(reference, other)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isSameEntry(DocumentReference first, DocumentReference second)
    {
        return first.equals(second) || isPublication(first, second) || isPublication(second, first);
    }

    /**
     * @return {@code true} if the second page is the one the first page is published to
     */
    private boolean isPublication(DocumentReference original, DocumentReference published)
    {
        return original.getName().equals(published.getName()) && isInPublicDataSpace(published)
            && original.getWikiReference().equals(published.getWikiReference());
    }

    private boolean isInPublicDataSpace(DocumentReference reference)
    {
        return Objects.equals(reference.getLastSpaceReference(), this.configuration.getPublicDataSpace());
    }

    private List<Entry> getActiveEntries() throws SecurityAdvisoryException
    {
        return filterActive(getAllEntries());
    }

    private List<Entry> filterActive(List<Entry> entries) throws SecurityAdvisoryException
    {
        Set<DocumentReference> publishedOriginals = getPublishedOriginals();
        return entries.stream()
            .filter(entry -> !publishedOriginals.contains(entry.reference()))
            .toList();
    }

    private List<Entry> getAllEntries() throws SecurityAdvisoryException
    {
        String statement = String.format(ENTRIES_STATEMENT,
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK,
            serializeClass());
        try {
            List<Object[]> rows = this.queryManager.createQuery(statement, Query.XWQL).execute();
            List<Entry> result = new ArrayList<>();
            for (Object[] row : rows) {
                DocumentReference reference = this.documentReferenceResolver.resolve(String.valueOf(row[0]));
                String link = (String) row[2];
                result.add(new Entry(reference, (String) row[1], link, getGhsaId(reference, link)));
            }
            return result;
        } catch (QueryException e) {
            throw new SecurityAdvisoryException("Error when retrieving the security entries", e);
        }
    }

    private Set<DocumentReference> getPublishedOriginals() throws SecurityAdvisoryException
    {
        String statement = String.format(PUBLISHED_ORIGINALS_STATEMENT, serializeClass(),
            this.entityReferenceSerializer.serialize(DisclosedAdvisoryPublisher.REDIRECT_CLASS_REFERENCE));
        try {
            List<String> names = this.queryManager.createQuery(statement, Query.XWQL).execute();
            Set<DocumentReference> result = new HashSet<>();
            for (String name : names) {
                result.add(this.documentReferenceResolver.resolve(name));
            }
            return result;
        } catch (QueryException e) {
            throw new SecurityAdvisoryException("Error when retrieving the published security entries", e);
        }
    }

    private String serializeClass()
    {
        return this.entityReferenceSerializer.serialize(
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CLASS_REFERENCE);
    }
}
