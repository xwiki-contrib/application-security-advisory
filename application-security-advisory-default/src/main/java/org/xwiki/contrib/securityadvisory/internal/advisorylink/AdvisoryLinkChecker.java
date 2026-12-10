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
package org.xwiki.contrib.securityadvisory.internal.advisorylink;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.commons.lang3.StringUtils;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;
import org.xwiki.contrib.securityadvisory.internal.DisclosedAdvisoryPublisher;
import org.xwiki.contrib.securityadvisory.internal.SecurityAdvisoryApplicationClassMandatoryDocumentInitializer;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.DocumentReferenceResolver;
import org.xwiki.model.reference.EntityReferenceSerializer;
import org.xwiki.query.Query;
import org.xwiki.query.QueryException;
import org.xwiki.query.QueryManager;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.XWikiException;

import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.inject.Provider;
import jakarta.inject.Singleton;

/**
 * Identify the GitHub advisory held by each security entry, to find the entries that hold the same advisory and the
 * entries that cannot be matched with their advisory.
 * <p>
 * An entry is identified by the GHSA identifier found in its advisory link or, when its link doesn't hold one, in its
 * page name, since imported entries are named after their GHSA identifier. Only the active entries are considered: a
 * published original redirects to its published page, which holds the same advisory and is the one that is kept up to
 * date. An entry and the page it's published to share the same name, the latter being in the public data space: they
 * are never reported as duplicates of each other, even when the redirect is missing because the publication failed
 * half-way. A discarded entry doesn't hold its advisory any longer: it's never reported as a duplicate, so that
 * discarding is a way to get rid of one.
 * <p>
 * The lookups about a single entry or advisory only query the entries that might match it, since they're performed on
 * each import and on each save changing an advisory link. Only {@link #getDuplicatedAdvisories()},
 * {@link #getEntriesWithoutGitHubAdvisoryLink()} and {@link #getLikelyDuplicatedEntries()} go through all the entries,
 * from a job started by an administrator.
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
        "select doc.fullName, doc.title, obj.%s, obj.%s from Document doc, doc.object(%s) as obj";

    private static final String ADVISORY_ENTRIES_CONDITION = " where lower(obj.%s) like :link or doc.name = :name";

    private static final String TITLE_ENTRIES_CONDITION = " where lower(doc.title) = :title";

    private static final String PUBLISHED_ORIGINALS_STATEMENT =
        "select doc.fullName from Document doc, doc.object(%s) as obj, doc.object(%s) as redirect";

    @Inject
    private QueryManager queryManager;

    @Inject
    private DocumentReferenceResolver<String> documentReferenceResolver;

    @Inject
    @Named("compactwiki")
    private EntityReferenceSerializer<String> entityReferenceSerializer;

    // The publisher looks for the duplicates of the advisories it publishes: it's provided lazily to break the cycle.
    @Inject
    private Provider<DisclosedAdvisoryPublisher> disclosedAdvisoryPublisherProvider;

    @Inject
    private Provider<XWikiContext> contextProvider;

    /**
     * A security entry, with the identifier of the advisory it holds if it can be found.
     *
     * @param reference the reference of the page holding the entry
     * @param title the title of the page
     * @param link the advisory link of the entry
     * @param state the state of the entry
     * @param ghsaId the normalized GHSA identifier of the advisory held by the entry, if any
     */
    private record Entry(DocumentReference reference, String title, String link, String state,
        Optional<String> ghsaId)
    {
        boolean isDiscarded()
        {
            return SecurityAdvisory.State.DISCARDED.name().equalsIgnoreCase(this.state);
        }

        boolean isDisclosed()
        {
            return SecurityAdvisory.State.DISCLOSED.name().equalsIgnoreCase(this.state);
        }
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
    public static boolean isGitHubAdvisoryLink(String link)
    {
        return getGhsaId(link).isPresent();
    }

    /**
     * @param reference the reference of a security entry
     * @param link the advisory link of the entry
     * @return the GHSA identifier of the advisory held by the entry, found in its link or else in its page name
     */
    public static Optional<String> getGhsaId(DocumentReference reference, String link)
    {
        Optional<String> result = getGhsaId(link);
        if (result.isEmpty() && GHSA_ID_PATTERN.matcher(reference.getName()).matches()) {
            result = Optional.of(normalize(reference.getName()));
        }
        return result;
    }

    private static String normalize(String ghsaId)
    {
        return GHSA_PREFIX + ghsaId.substring(GHSA_PREFIX.length()).toLowerCase(Locale.ROOT);
    }

    /**
     * @param ghsaId the GHSA identifier of an advisory
     * @return the active entries holding this advisory, the discarded ones last and, among the others, the pages in the
     *     public data space first, since a published page is the one kept up to date when its original lost its
     *     redirect
     * @throws SecurityAdvisoryException in case of problem to query or load the entries
     */
    public List<DocumentReference> getEntries(String ghsaId) throws SecurityAdvisoryException
    {
        if (ghsaId == null || !GHSA_ID_PATTERN.matcher(ghsaId).matches()) {
            return List.of();
        }
        return getAdvisoryEntries(normalize(ghsaId)).stream()
            .sorted(Comparator.comparing(Entry::isDiscarded).thenComparing(
                entry -> !this.disclosedAdvisoryPublisherProvider.get().isInPublicDataSpace(entry.reference())))
            .map(Entry::reference)
            .toList();
    }

    /**
     * @param entryReference the reference of a security entry, which might not exist yet
     * @param link the advisory link of the entry
     * @return the other active entries, not discarded, holding the same advisory as the given entry, apart from the
     *     page it's published to, or an empty list if the advisory of the entry cannot be identified
     * @throws SecurityAdvisoryException in case of problem to query or load the entries
     */
    public List<DocumentReference> getDuplicates(DocumentReference entryReference, String link)
        throws SecurityAdvisoryException
    {
        Optional<String> ghsaId = getGhsaId(entryReference, link);
        if (ghsaId.isEmpty()) {
            return List.of();
        }
        return getAdvisoryEntries(ghsaId.get()).stream()
            .filter(entry -> !entry.isDiscarded() && !isSameEntry(entry.reference(), entryReference))
            .map(Entry::reference)
            .toList();
    }

    /**
     * Look for the entries that might hold the same advisory as the given entry although they cannot be matched with
     * it: the other active entries, not discarded, having the same title, when the advisory of one of the two entries
     * cannot be identified. Two entries whose advisories are both identified hold different advisories, even with the
     * same title.
     *
     * @param reference the reference of the entry, which might not exist yet
     * @param title the title of the entry
     * @param link the advisory link of the entry
     * @return the active entries that might hold the same advisory as the given entry
     * @throws SecurityAdvisoryException in case of problem to query or load the entries
     */
    public List<DocumentReference> getLikelyDuplicates(DocumentReference reference, String title, String link)
        throws SecurityAdvisoryException
    {
        if (StringUtils.isBlank(title)) {
            return List.of();
        }
        boolean identified = getGhsaId(reference, link).isPresent();
        List<Entry> candidates = queryEntries(TITLE_ENTRIES_CONDITION, Map.of("title", normalizeTitle(title)));
        return filterActive(candidates).stream()
            .filter(entry -> !entry.isDiscarded() && !(identified && entry.ghsaId().isPresent())
                && !isSameEntry(entry.reference(), reference))
            .map(Entry::reference)
            .toList();
    }

    /**
     * Go through all the entries of the current wiki.
     *
     * @return the GHSA identifiers of the advisories held by several active entries, not discarded, with these entries,
     *     ordered by identifier
     * @throws SecurityAdvisoryException in case of problem to query the entries
     */
    public Map<String, List<DocumentReference>> getDuplicatedAdvisories() throws SecurityAdvisoryException
    {
        Map<String, List<DocumentReference>> entriesById = new LinkedHashMap<>();
        getAllActiveEntries().stream()
            .filter(entry -> !entry.isDiscarded() && entry.ghsaId().isPresent())
            .sorted(Comparator.comparing(entry -> entry.ghsaId().get()))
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
     * Go through all the entries of the current wiki.
     *
     * @return the active entries, not discarded, whose advisory link doesn't point to a GitHub advisory, including the
     *     entries without advisory link
     * @throws SecurityAdvisoryException in case of problem to query the entries
     */
    public List<DocumentReference> getEntriesWithoutGitHubAdvisoryLink() throws SecurityAdvisoryException
    {
        return getAllActiveEntries().stream()
            .filter(entry -> !entry.isDiscarded() && !isGitHubAdvisoryLink(entry.link()))
            .map(Entry::reference)
            .toList();
    }

    /**
     * Go through all the entries of the current wiki, to find the advisories that the importer still updates.
     *
     * @return the GitHub advisory links of the active entries that are neither disclosed nor discarded, since the
     *     importer doesn't update these entries any longer, without duplicates
     * @throws SecurityAdvisoryException in case of problem to query the entries
     * @since 2.3.4
     */
    public List<String> getImportedAdvisoryLinks() throws SecurityAdvisoryException
    {
        return getAllActiveEntries().stream()
            .filter(entry -> !entry.isDiscarded() && !entry.isDisclosed() && isGitHubAdvisoryLink(entry.link()))
            .map(entry -> entry.link().trim())
            .distinct()
            .toList();
    }

    /**
     * Go through all the entries of the current wiki, to find the entries that might hold the same advisory although
     * they cannot be matched, as {@link #getLikelyDuplicates(DocumentReference, String, String)} does for one entry.
     *
     * @return the titles shared by several active entries, not discarded, the advisory of one of them at least not
     *     being identified, with these entries, ordered by title
     * @throws SecurityAdvisoryException in case of problem to query the entries
     */
    public Map<String, List<DocumentReference>> getLikelyDuplicatedEntries() throws SecurityAdvisoryException
    {
        Map<String, List<Entry>> entriesByTitle = new LinkedHashMap<>();
        getAllActiveEntries().stream()
            .filter(entry -> !entry.isDiscarded() && StringUtils.isNotBlank(entry.title()))
            .sorted(Comparator.comparing(entry -> normalizeTitle(entry.title())))
            .forEach(entry -> entriesByTitle.computeIfAbsent(normalizeTitle(entry.title()), key -> new ArrayList<>())
                .add(entry));
        Map<String, List<DocumentReference>> result = new LinkedHashMap<>();
        entriesByTitle.values().forEach(entries -> {
            List<DocumentReference> references = entries.stream().map(Entry::reference).toList();
            if (entries.stream().anyMatch(entry -> entry.ghsaId().isEmpty()) && hasDistinctEntries(references)) {
                result.put(entries.get(0).title().trim(), references);
            }
        });
        return result;
    }

    private static String normalizeTitle(String title)
    {
        return title.trim().toLowerCase(Locale.ROOT);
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
        return this.disclosedAdvisoryPublisherProvider.get().getPublicReference(original).equals(published);
    }

    /**
     * Query the entries whose link contains the GHSA identifier, or which are named after it, then keep the active
     * ones that actually hold the advisory: the identifier might be part of another one in a link written by hand.
     */
    private List<Entry> getAdvisoryEntries(String ghsaId) throws SecurityAdvisoryException
    {
        String condition = String.format(ADVISORY_ENTRIES_CONDITION,
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK);
        List<Entry> candidates = queryEntries(condition,
            Map.of("link", String.format("%%%s%%", ghsaId.toLowerCase(Locale.ROOT)), "name", ghsaId));
        Optional<String> expectedId = Optional.of(ghsaId);
        return filterActive(candidates).stream()
            .filter(entry -> entry.ghsaId().equals(expectedId))
            .toList();
    }

    /**
     * Load the few given entries to ignore the published originals, which hold a redirect.
     */
    private List<Entry> filterActive(List<Entry> entries) throws SecurityAdvisoryException
    {
        XWikiContext context = this.contextProvider.get();
        DisclosedAdvisoryPublisher publisher = this.disclosedAdvisoryPublisherProvider.get();
        List<Entry> result = new ArrayList<>();
        for (Entry entry : entries) {
            try {
                if (!publisher.isPublishedOriginal(context.getWiki().getDocument(entry.reference(), context))) {
                    result.add(entry);
                }
            } catch (XWikiException e) {
                throw new SecurityAdvisoryException(
                    String.format("Error while loading the security entry [%s]", entry.reference()), e);
            }
        }
        return result;
    }

    private List<Entry> getAllActiveEntries() throws SecurityAdvisoryException
    {
        Set<DocumentReference> publishedOriginals = getPublishedOriginals();
        return queryEntries("", Map.of()).stream()
            .filter(entry -> !publishedOriginals.contains(entry.reference()))
            .toList();
    }

    private List<Entry> queryEntries(String condition, Map<String, Object> parameters)
        throws SecurityAdvisoryException
    {
        String statement = String.format(ENTRIES_STATEMENT,
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_ADVISORY_LINK,
            SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.FIELD_STATE,
            serializeClass()) + condition;
        try {
            Query query = this.queryManager.createQuery(statement, Query.XWQL);
            for (Map.Entry<String, Object> parameter : parameters.entrySet()) {
                query.bindValue(parameter.getKey(), parameter.getValue());
            }
            List<Object[]> rows = query.execute();
            List<Entry> result = new ArrayList<>();
            for (Object[] row : rows) {
                DocumentReference reference = this.documentReferenceResolver.resolve(String.valueOf(row[0]));
                String link = (String) row[2];
                result.add(new Entry(reference, (String) row[1], link, (String) row[3], getGhsaId(reference, link)));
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
