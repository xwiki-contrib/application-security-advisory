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
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.query.Query;
import org.xwiki.query.QueryManager;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.xpn.xwiki.test.junit5.mockito.OldcoreTest;
import com.xpn.xwiki.test.reference.ReferenceComponentList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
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

    private static final String ENTRIES = "xwiki:SecurityAdvisoryApplication.SecurityEntries.";

    private static final String DISCLOSED = "xwiki:SecurityAdvisoryApplication.DisclosedEntries.";

    private static final String TITLE = "Advisory title";

    @InjectMockComponents
    private AdvisoryLinkChecker checker;

    @MockComponent
    private QueryManager queryManager;

    @MockComponent
    private SecurityAdvisoryConfiguration configuration;

    private final List<Object[]> entries = new ArrayList<>();

    private final List<String> publishedOriginals = new ArrayList<>();

    @BeforeEach
    void setUp() throws Exception
    {
        when(this.configuration.getPublicDataSpace()).thenReturn(
            new SpaceReference("xwiki", "SecurityAdvisoryApplication", "DisclosedEntries"));

        Query entriesQuery = mock(Query.class);
        when(entriesQuery.execute()).thenReturn((List) this.entries);
        Query publishedQuery = mock(Query.class);
        when(publishedQuery.execute()).thenReturn((List) this.publishedOriginals);
        when(this.queryManager.createQuery(anyString(), eq(Query.XWQL))).thenAnswer(
            invocation -> invocation.<String>getArgument(0).contains("XWiki.RedirectClass") ? publishedQuery
                : entriesQuery);
    }

    private DocumentReference entry(String fullName, String title, String link)
    {
        this.entries.add(new Object[] { fullName, title, link });
        String[] parts = fullName.substring("xwiki:".length()).split("\\.");
        return new DocumentReference("xwiki", List.of(parts[0], parts[1]), parts[2]);
    }

    private DocumentReference publishedOriginal(String fullName, String title, String link)
    {
        this.publishedOriginals.add(fullName);
        return entry(fullName, title, link);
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
        assertTrue(AdvisoryLinkChecker.isAdvisoryLink(link));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
        "1.3.0,1.2.4",
        GHSA_ID,
        "https://github.com/xwiki/xwiki-platform/security/advisories",
        "https://github.com/xwiki/xwiki-platform/security/advisories/" + GHSA_ID + "/edit",
        "https://example.org/xwiki/xwiki-platform/security/advisories/" + GHSA_ID,
        "https://jira.xwiki.org/browse/XWIKI-1"
    })
    void getGhsaIdFromOtherLink(String link)
    {
        assertEquals(Optional.empty(), AdvisoryLinkChecker.getGhsaId(link));
        assertFalse(AdvisoryLinkChecker.isAdvisoryLink(link));
    }

    @Test
    void getEntriesByLinkOrPageName() throws Exception
    {
        DocumentReference byLink = entry(ENTRIES + "entry1", TITLE, ADVISORY_LINK + "/");
        DocumentReference byName = entry(ENTRIES + GHSA_ID, TITLE, "1.3.0,1.2.4");
        publishedOriginal(ENTRIES + "entry2", TITLE, ADVISORY_LINK);
        entry(ENTRIES + "entry6", "Other", "https://github.com/xwiki/xwiki-platform/security/advisories/"
            + "GHSA-gggg-hhhh-jjjj");

        assertEquals(List.of(byLink, byName), this.checker.getEntries("ghsa-AAAA-bbbb-cccc"));
        assertEquals(List.of(), this.checker.getEntries("not-an-id"));
    }

    @Test
    void getDuplicatesIgnoresThePublishedPage() throws Exception
    {
        DocumentReference original = publishedOriginal(ENTRIES + "entry1", TITLE, ADVISORY_LINK);
        DocumentReference published = entry(DISCLOSED + "entry1", TITLE, ADVISORY_LINK);
        DocumentReference imported = entry(ENTRIES + GHSA_ID, TITLE, ADVISORY_LINK);

        assertEquals(List.of(imported), this.checker.getDuplicates(original));
        assertEquals(List.of(imported), this.checker.getDuplicates(published));
        assertEquals(List.of(published), this.checker.getDuplicates(imported));
    }

    @Test
    void getDuplicatesOfUnidentifiedEntry() throws Exception
    {
        DocumentReference manual = entry(ENTRIES + "entry1", TITLE, "1.3.0,1.2.4");
        entry(ENTRIES + "entry2", TITLE, "");

        assertEquals(List.of(), this.checker.getDuplicates(manual));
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
        entry(ENTRIES + "entry2", TITLE, "");

        assertEquals(Map.of("GHSA-dddd-eeee-ffff", List.of(firstCopy, secondCopy)),
            this.checker.getDuplicatedAdvisories());
    }

    @Test
    void getEntriesWithoutAdvisoryLink() throws Exception
    {
        entry(ENTRIES + GHSA_ID, TITLE, ADVISORY_LINK);
        DocumentReference wrongLink = entry(ENTRIES + "entry1", TITLE, "1.3.0,1.2.4");
        DocumentReference noLink = entry(ENTRIES + "entry2", TITLE, null);
        publishedOriginal(ENTRIES + "entry5", TITLE, "");

        assertEquals(List.of(wrongLink, noLink), this.checker.getEntriesWithoutAdvisoryLink());
    }

    @Test
    void getLikelyDuplicates() throws Exception
    {
        DocumentReference manual = entry(ENTRIES + "entry1", "  advisory   title", "");
        DocumentReference otherAdvisory = entry(ENTRIES + "GHSA-gggg-hhhh-jjjj", TITLE, "");
        entry(ENTRIES + "entry2", "Another title", "");
        DocumentReference imported =
            new DocumentReference("xwiki", List.of("SecurityAdvisoryApplication", "SecurityEntries"), GHSA_ID);

        // The new entry of the import might be the manual entry, but not the entry of another advisory.
        assertEquals(List.of(manual), this.checker.getLikelyDuplicates(imported, TITLE, ADVISORY_LINK));
        // The manual entry might be any entry having the same title.
        assertEquals(List.of(otherAdvisory), this.checker.getLikelyDuplicates(manual, TITLE, ""));
        assertEquals(List.of(), this.checker.getLikelyDuplicates(manual, " ", ""));
    }
}
