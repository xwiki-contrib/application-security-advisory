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
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.xwiki.contrib.securityadvisory.internal.DisclosedAdvisoryPublisher;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.XWikiContext;
import com.xpn.xwiki.doc.XWikiDocument;
import com.xpn.xwiki.test.MockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.InjectMockitoOldcore;
import com.xpn.xwiki.test.junit5.mockito.OldcoreTest;
import com.xpn.xwiki.test.reference.ReferenceComponentList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link AdvisoryLinkChecker}.
 *
 * @version $Id$
 */
@OldcoreTest
@ReferenceComponentList
class AdvisoryLinkCheckerTest
{
    private static final String GHSA_ID = "GHSA-aaaa-bbbb-cccc";

    private static final String ADVISORY_LINK =
        "https://github.com/xwiki/xwiki-platform/security/advisories/" + GHSA_ID;

    private static final String OTHER_LINK =
        "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-gggg-hhhh-jjjj";

    private static final String WRONG_LINK = "1.3.0,1.2.4";

    private static final String ADVISORIES_URL = "https://github.com/xwiki/xwiki-platform/security/advisories/";

    private static final String ENTRIES = "xwiki:SecurityAdvisoryApplication.SecurityEntries.";

    private static final String DISCLOSED = "xwiki:SecurityAdvisoryApplication.DisclosedEntries.";

    private static final String TITLE = "Advisory title";

    private static final String ANNOUNCED = "ANNOUNCED";

    @InjectMockComponents
    private AdvisoryLinkChecker checker;

    @MockComponent
    private QueryManager queryManager;

    @MockComponent
    private DisclosedAdvisoryPublisher disclosedAdvisoryPublisher;

    @InjectMockitoOldcore
    private MockitoOldcore oldcore;

    /**
     * The rows of all the entries, as {@code fullName, title, advisoryLink, status}.
     */
    private final List<Object[]> entries = new ArrayList<>();

    private final List<String> publishedOriginals = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception
    {
        SpaceReference publicDataSpace = new SpaceReference("xwiki", "SecurityAdvisoryApplication", "DisclosedEntries");
        when(this.disclosedAdvisoryPublisher.getPublicReference(any())).thenAnswer(invocation ->
            new DocumentReference(invocation.<DocumentReference>getArgument(0).getName(), publicDataSpace));
        when(this.disclosedAdvisoryPublisher.isInPublicDataSpace(any())).thenAnswer(invocation ->
            publicDataSpace.equals(invocation.<DocumentReference>getArgument(0).getLastSpaceReference()));
        when(this.disclosedAdvisoryPublisher.isPublishedOriginal(any())).thenAnswer(invocation -> invocation
            .<XWikiDocument>getArgument(0).getXObject(DisclosedAdvisoryPublisher.REDIRECT_CLASS_REFERENCE) != null);
        when(this.queryManager.createQuery(anyString(), eq(Query.XWQL)))
            .thenAnswer(invocation -> mockQuery(invocation.getArgument(0)));
    }

    /**
     * Run the queries of the checker on the entries, as the database would: the values are lowercased only when the
     * statement asks for it.
     */
    private Query mockQuery(String statement) throws Exception
    {
        Query query = mock(Query.class);
        Map<String, Object> parameters = new HashMap<>();
        when(query.bindValue(anyString(), any())).thenAnswer(invocation -> {
            parameters.put(invocation.getArgument(0), invocation.getArgument(1));
            return query;
        });
        when(query.execute()).thenAnswer(invocation -> {
            if (statement.contains("XWiki.RedirectClass")) {
                return this.publishedOriginals;
            }
            return this.entries.stream().filter(row -> matches(statement, parameters, row)).toList();
        });
        return query;
    }

    private static boolean matches(String statement, Map<String, Object> parameters, Object[] row)
    {
        String name = ((String) row[0]).substring(((String) row[0]).lastIndexOf('.') + 1);
        String title = lowerIfAsked(statement, "lower(doc.title)", String.valueOf(row[1]));
        String link = lowerIfAsked(statement, "lower(obj.advisoryLink)", String.valueOf(row[2]));
        if (statement.contains(" like :link or doc.name = :name")) {
            String pattern = ((String) parameters.get("link")).replace("%", "");
            return link.contains(pattern) || name.equals(parameters.get("name"));
        } else if (statement.contains(" = :title")) {
            return title.equals(parameters.get("title"));
        }
        return !statement.contains(" where ");
    }

    private static String lowerIfAsked(String statement, String lowerCall, String value)
    {
        return statement.contains(lowerCall) ? value.toLowerCase(Locale.ROOT) : value;
    }

    private DocumentReference entry(String fullName, String title, String link, String state)
    {
        this.entries.add(new Object[] { fullName, title, link, state });
        String[] parts = fullName.substring("xwiki:".length()).split("\\.");
        return new DocumentReference("xwiki", List.of(parts[0], parts[1]), parts[2]);
    }

    private DocumentReference entry(String fullName, String title, String link)
    {
        return entry(fullName, title, link, ANNOUNCED);
    }

    private DocumentReference publishedOriginal(String fullName, String title, String link) throws Exception
    {
        DocumentReference reference = entry(fullName, title, link, "DISCLOSED");
        this.publishedOriginals.add(fullName);
        XWikiContext context = this.oldcore.getXWikiContext();
        XWikiDocument document = new XWikiDocument(reference);
        document.newXObject(DisclosedAdvisoryPublisher.REDIRECT_CLASS_REFERENCE, context);
        this.oldcore.getSpyXWiki().saveDocument(document, context);
        return reference;
    }

    @ParameterizedTest
    @ValueSource(strings = {
        ADVISORY_LINK,
        ADVISORY_LINK + "/",
        " " + ADVISORY_LINK + " ",
        "https://github.com/xwiki/xwiki-platform/security/advisories/ghsa-AAAA-BBBB-CCCC",
        "http://www.github.com/xwiki/xwiki-platform/security/advisories/" + GHSA_ID + "#advisory-comment-1",
        "https://github.com/advisories/" + GHSA_ID
    })
    void getGhsaIdFromAdvisoryLink(String link)
    {
        assertEquals(Optional.of(GHSA_ID), AdvisoryLinkChecker.getGhsaId(link));
        assertTrue(AdvisoryLinkChecker.isGitHubAdvisoryLink(link));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
        WRONG_LINK,
        GHSA_ID,
        "https://github.com/xwiki/xwiki-platform/security/advisories",
        "https://github.com/xwiki/xwiki-platform/security/advisories/" + GHSA_ID + "/edit",
        "https://example.org/xwiki/xwiki-platform/security/advisories/" + GHSA_ID,
        "https://jira.xwiki.org/browse/XWIKI-1"
    })
    void getGhsaIdFromOtherLink(String link)
    {
        assertEquals(Optional.empty(), AdvisoryLinkChecker.getGhsaId(link));
        assertFalse(AdvisoryLinkChecker.isGitHubAdvisoryLink(link));
    }

    @Test
    void getEntriesByLinkOrPageName() throws Exception
    {
        DocumentReference discarded = entry(ENTRIES + "entry0", TITLE, ADVISORY_LINK, "DISCARDED");
        DocumentReference byLink = entry(ENTRIES + "entry1", TITLE, ADVISORY_LINK + "/");
        DocumentReference byName = entry(ENTRIES + GHSA_ID, TITLE, WRONG_LINK);
        publishedOriginal(ENTRIES + "entry2", TITLE, ADVISORY_LINK);
        entry(ENTRIES + "entry6", "Other", OTHER_LINK);
        // The link holds the identifier, but points to another page.
        entry(ENTRIES + "entry7", TITLE, ADVISORY_LINK + "/edit");

        // The discarded entries are the last resort.
        assertEquals(List.of(byLink, byName, discarded), this.checker.getEntries("ghsa-AAAA-bbbb-cccc"));
        assertEquals(List.of(), this.checker.getEntries("not-an-id"));
    }

    @Test
    void getEntriesPrefersThePublishedPage() throws Exception
    {
        DocumentReference discardedPublished = entry(DISCLOSED + "entry0", TITLE, ADVISORY_LINK, "DISCARDED");
        // The publication of the advisory failed half-way: the original has no redirect.
        DocumentReference original = entry(ENTRIES + "entry1", TITLE, ADVISORY_LINK, "DISCLOSABLE");
        DocumentReference published = entry(DISCLOSED + "entry1", TITLE, ADVISORY_LINK, "DISCLOSED");

        assertEquals(List.of(published, original, discardedPublished), this.checker.getEntries(GHSA_ID));
    }

    @Test
    void getDuplicatesIgnoresThePublishedPageAndTheDiscardedEntries() throws Exception
    {
        DocumentReference original = publishedOriginal(ENTRIES + "entry1", TITLE, ADVISORY_LINK);
        DocumentReference published = entry(DISCLOSED + "entry1", TITLE, ADVISORY_LINK);
        DocumentReference imported = entry(ENTRIES + GHSA_ID, TITLE, ADVISORY_LINK);
        entry(ENTRIES + "entry2", TITLE, ADVISORY_LINK, "DISCARDED");

        assertEquals(List.of(imported), this.checker.getDuplicates(original, ADVISORY_LINK));
        assertEquals(List.of(imported), this.checker.getDuplicates(published, ADVISORY_LINK));
        assertEquals(List.of(published), this.checker.getDuplicates(imported, ADVISORY_LINK));
    }

    @Test
    void getDuplicatesOfNewEntry() throws Exception
    {
        DocumentReference imported = entry(ENTRIES + GHSA_ID, TITLE, WRONG_LINK);
        DocumentReference newEntry =
            new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"), "entry1");

        assertEquals(List.of(imported), this.checker.getDuplicates(newEntry, ADVISORY_LINK + "/"));
        assertEquals(List.of(), this.checker.getDuplicates(newEntry, OTHER_LINK));
        assertEquals(List.of(), this.checker.getDuplicates(newEntry, WRONG_LINK));
    }

    @Test
    void getDuplicatedAdvisories() throws Exception
    {
        // An advisory published as two disclosed copies.
        String duplicatedLink = "https://github.com/xwiki/xwiki-commons/security/advisories/GHSA-dddd-eeee-ffff";
        publishedOriginal(ENTRIES + "entry3", TITLE, duplicatedLink);
        publishedOriginal(ENTRIES + "entry4", TITLE, duplicatedLink);
        DocumentReference firstCopy = entry(DISCLOSED + "entry3", TITLE, duplicatedLink);
        DocumentReference secondCopy = entry(DISCLOSED + "entry4", TITLE, duplicatedLink);
        // A published advisory whose original lost its redirect isn't a duplicate.
        entry(ENTRIES + "entry1", TITLE, ADVISORY_LINK);
        entry(DISCLOSED + "entry1", TITLE, ADVISORY_LINK);
        // A duplicate discarded after being merged isn't reported.
        entry(ENTRIES + "entry5", TITLE, ADVISORY_LINK, "DISCARDED");
        entry(ENTRIES + "entry2", TITLE, "");

        assertEquals(Map.of("GHSA-dddd-eeee-ffff", List.of(firstCopy, secondCopy)),
            this.checker.getDuplicatedAdvisories());
    }

    @Test
    void getEntriesWithoutGitHubAdvisoryLink() throws Exception
    {
        entry(ENTRIES + GHSA_ID, TITLE, ADVISORY_LINK);
        DocumentReference wrongLink = entry(ENTRIES + "entry1", TITLE, WRONG_LINK);
        DocumentReference noLink = entry(ENTRIES + "entry2", TITLE, null);
        publishedOriginal(ENTRIES + "entry5", TITLE, "");
        entry(ENTRIES + "entry6", TITLE, "", "DISCARDED");

        assertEquals(List.of(wrongLink, noLink), this.checker.getEntriesWithoutGitHubAdvisoryLink());
    }

    @Test
    void getImportedAdvisoryLinks() throws Exception
    {
        entry(ENTRIES + GHSA_ID, TITLE, " " + ADVISORY_LINK + " ");
        // Another entry holding the same advisory: the advisory is imported once.
        entry(ENTRIES + "entry1", TITLE, ADVISORY_LINK);
        entry(ENTRIES + "entry2", TITLE, WRONG_LINK);
        entry(ENTRIES + "entry3", TITLE, ADVISORIES_URL + "GHSA-1111-2222-3333", "DISCLOSED");
        entry(ENTRIES + "entry4", TITLE, ADVISORIES_URL + "GHSA-4444-5555-6666", "DISCARDED");
        publishedOriginal(ENTRIES + "entry5", TITLE, ADVISORIES_URL + "GHSA-7777-8888-9999");

        assertEquals(List.of(ADVISORY_LINK), this.checker.getImportedAdvisoryLinks());
    }

    @Test
    void getLikelyDuplicates() throws Exception
    {
        DocumentReference manual = entry(ENTRIES + "entry1", "advisory TITLE", "");
        DocumentReference otherAdvisory = entry(ENTRIES + "GHSA-gggg-hhhh-jjjj", TITLE, "");
        entry(ENTRIES + "entry2", "Another title", "");
        entry(ENTRIES + "entry3", TITLE, "", "DISCARDED");
        DocumentReference imported =
            new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"), GHSA_ID);

        // The new entry of the import might be the manual entry, but not the entry of another advisory.
        assertEquals(List.of(manual), this.checker.getLikelyDuplicates(imported, " " + TITLE, ADVISORY_LINK));
        // The manual entry might be any entry having the same title.
        assertEquals(List.of(otherAdvisory), this.checker.getLikelyDuplicates(manual, TITLE, ""));
        assertEquals(List.of(), this.checker.getLikelyDuplicates(manual, " ", ""));
    }

    @Test
    void getLikelyDuplicatedEntries() throws Exception
    {
        DocumentReference manual = entry(ENTRIES + "entry1", "advisory TITLE ", WRONG_LINK);
        DocumentReference identified = entry(ENTRIES + "GHSA-gggg-hhhh-jjjj", TITLE, "");
        entry(ENTRIES + "entry2", TITLE, "", "DISCARDED");
        // Two entries whose advisories are both identified hold different advisories.
        entry(ENTRIES + "entry3", "Both identified", ADVISORY_LINK);
        entry(ENTRIES + "entry4", "Both identified", OTHER_LINK);
        // An entry and the page it's published to are the same entry.
        entry(ENTRIES + "entry5", "Published", WRONG_LINK);
        entry(DISCLOSED + "entry5", "Published", WRONG_LINK);
        entry(ENTRIES + "entry6", "Alone", "");
        entry(ENTRIES + "entry7", " ", "");
        entry(ENTRIES + "entry8", " ", "");

        assertEquals(Map.of("advisory TITLE", List.of(manual, identified)), this.checker.getLikelyDuplicatedEntries());
    }
}
