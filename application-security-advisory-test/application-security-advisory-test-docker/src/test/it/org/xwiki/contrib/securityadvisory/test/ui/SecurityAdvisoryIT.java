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
package org.xwiki.contrib.securityadvisory.test.ui;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.apache.commons.httpclient.HttpMethod;
import org.apache.commons.httpclient.UsernamePasswordCredentials;
import org.apache.commons.httpclient.methods.PutMethod;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.test.po.SecurityAdvisoryEditPage;
import org.xwiki.contrib.securityadvisory.test.po.SecurityAdvisoryHomePage;
import org.xwiki.contrib.securityadvisory.test.po.SecurityAdvisoryHomePage.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.test.po.SecurityAdvisorySchedulerJobs;
import org.xwiki.contrib.securityadvisory.test.po.SecurityAdvisoryViewPage;
import org.xwiki.livedata.test.po.TableLayoutElement;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.model.reference.ObjectReference;
import org.xwiki.model.reference.SpaceReference;
import org.xwiki.rest.model.jaxb.Object;
import org.xwiki.rest.model.jaxb.Page;
import org.xwiki.rest.model.jaxb.Property;
import org.xwiki.rest.resources.objects.ObjectResource;
import org.xwiki.rest.resources.pages.PageResource;
import org.xwiki.test.docker.junit5.TestReference;
import org.xwiki.test.docker.junit5.UITest;
import org.xwiki.test.ui.TestUtils;
import org.xwiki.test.ui.po.ViewPage;
import org.xwiki.test.ui.po.editor.ObjectEditPage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.xwiki.contrib.securityadvisory.SecurityAdvisory.State.ANNOUNCED;
import static org.xwiki.contrib.securityadvisory.SecurityAdvisory.State.COMPLETED;
import static org.xwiki.contrib.securityadvisory.SecurityAdvisory.State.DISCLOSABLE;
import static org.xwiki.contrib.securityadvisory.SecurityAdvisory.State.DISCLOSED;
import static org.xwiki.contrib.securityadvisory.SecurityAdvisory.State.DRAFT;
import static org.xwiki.test.ui.TestUtils.RestTestUtils.property;

/**
 * Functional tests of the lifecycle of an advisory: creation, announce, release of its patched versions, computation of
 * its embargo date, switch to disclosable once that date is reached, and disclosure, from the entry or by switching its
 * state in the object editor.
 *
 * @version $Id$
 */
@UITest(
    properties = {
        // The Scheduler home page, from which the scheduler jobs of the application are triggered, needs programming
        // rights to list and trigger the jobs.
        "xwikiPropertiesAdditionalProperties=test.prchecker.excludePattern=xwiki:Scheduler\\.WebHome",
        // Add the Scheduler plugin, which runs the scheduler jobs of the application.
        "xwikiCfgPlugins=com.xpn.xwiki.plugin.skinx.JsSkinExtensionPlugin,"
            + "com.xpn.xwiki.plugin.skinx.JsSkinFileExtensionPlugin,"
            + "com.xpn.xwiki.plugin.skinx.CssSkinExtensionPlugin,"
            + "com.xpn.xwiki.plugin.skinx.CssSkinFileExtensionPlugin,"
            + "com.xpn.xwiki.plugin.skinx.LinkExtensionPlugin,"
            + "com.xpn.xwiki.plugin.scheduler.SchedulerPlugin"
    },
    extraJARs = {
        // The Scheduler plugin needs to be in WEB-INF/lib since it's defined in xwiki.cfg and plugins are loaded by
        // XWiki at startup, i.e. before extensions are provisioned for the tests.
        "org.xwiki.platform:xwiki-platform-scheduler-api"
    },
    resolveExtraJARs = true
)
class SecurityAdvisoryIT
{
    private static final String RELEASE_NOTE_CLASS = "ReleaseNotes.Code.ReleaseNoteClass";

    private static final DateTimeFormatter RELEASE_DATE_FORMAT = DateTimeFormatter.ofPattern("dd/MM/yyyy");

    /**
     * The embargo duration configured by default: 90 days after the release of the last patched version.
     */
    private static final int EMBARGO_DAYS = 90;

    /**
     * The release of XWiki core modules are looked for in the release notes of the XWiki product, and only there.
     */
    private static final String PRODUCT = "XWiki";

    private static final String PACKAGE_ID = "org.xwiki.platform:xwiki-platform-security-advisory-test";

    /**
     * A second package impacted by the advisory, patched in the last patched version only.
     */
    private static final String SECOND_PACKAGE_ID = "org.xwiki.platform:xwiki-platform-security-advisory-other-test";

    private static final List<String> AFFECTED_RANGES = List.of("[1.0,42.1.1)", "[42.2.0-rc-1,42.2.0)");

    private static final List<String> SECOND_PACKAGE_AFFECTED_RANGES = List.of("[1.0,42.2.0)");

    private static final String FIRST_PATCHED_VERSION = "42.1.1";

    private static final String LAST_PATCHED_VERSION = "42.2.0";

    /**
     * Released more than {@link #EMBARGO_DAYS} ago, so that the embargo of the advisory is over once computed.
     */
    private static final LocalDate FIRST_RELEASE_DATE = LocalDate.of(2020, 1, 10);

    private static final LocalDate LAST_RELEASE_DATE = LocalDate.of(2020, 3, 15);

    /**
     * The release date of a release note located outside of the Release Notes application data.
     */
    private static final LocalDate OTHER_RELEASE_DATE = LocalDate.of(2001, 2, 1);

    private static final String ADVISORY_TITLE = "Remote code execution in the test module";

    private static final String RECENT_ADVISORY_TITLE = "Recently patched advisory";

    private static final String OBJECT_EDITOR_ADVISORY_TITLE = "Advisory disclosed from the object editor";

    private static final String TITLE_COLUMN = "Page Title";

    private static final String STATUS_COLUMN = "status";

    private static final String STATUS_PROPERTY = "status";

    private static final SpaceReference DISCLOSED_ENTRIES_SPACE =
        new SpaceReference("xwiki", "SecurityAdvisoryApplication", "DisclosedEntries");

    private static final List<String> CODE_SPACE = List.of("SecurityAdvisoryApplication", "Code");

    private static final int UNAUTHORIZED = 401;

    private static final String ADVISORY_LINK_PROPERTY = "advisoryLink";

    private static final String ADVISORY_LINK =
        "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-aaaa-bbbb-cccc";

    private static final String OTHER_ADVISORY_LINK =
        "https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-dddd-eeee-ffff";

    /**
     * The advisory created by the first test and followed by the next ones.
     */
    private static DocumentReference advisoryReference;

    /**
     * The announced advisory created by the third test, whose embargo date is not reached yet.
     */
    private static DocumentReference recentAdvisoryReference;

    @Test
    @Order(1)
    void createAndAnnounceAdvisory(TestUtils setup) throws Exception
    {
        setup.loginAsSuperAdmin();

        SecurityAdvisoryEditPage editPage = SecurityAdvisoryHomePage.gotoPage().clickAddAdvisory();
        editPage.setTitle(ADVISORY_TITLE);
        editPage.setComputeEmbargoDate(true);
        SecurityAdvisoryViewPage advisoryPage = editPage.save();
        assertEquals(ADVISORY_TITLE, advisoryPage.getDocumentTitle());
        assertEquals(DRAFT, advisoryPage.getStatus());
        advisoryReference = advisoryPage.getAdvisoryReference();

        // No UI allows to add the impacted packages: they are imported along with the advisory from GitHub.
        addImpactedPackage(setup, advisoryReference, PACKAGE_ID, AFFECTED_RANGES, FIRST_PATCHED_VERSION,
            LAST_PATCHED_VERSION);
        addImpactedPackage(setup, advisoryReference, SECOND_PACKAGE_ID, SECOND_PACKAGE_AFFECTED_RANGES,
            LAST_PATCHED_VERSION);

        advisoryPage = SecurityAdvisoryViewPage.gotoPage(advisoryReference);
        assertEquals(Map.of(FIRST_PATCHED_VERSION, false, LAST_PATCHED_VERSION, false),
            advisoryPage.getPatchedVersions(PACKAGE_ID));
        assertEquals(Optional.empty(), advisoryPage.getEmbargoDate());

        advisoryPage = advisoryPage.markCompleted();
        assertEquals(COMPLETED, advisoryPage.getStatus());

        advisoryPage = advisoryPage.markAnnounced();
        assertEquals(ANNOUNCED, advisoryPage.getStatus());
        // The patched versions are not released yet.
        assertEquals(Optional.empty(), advisoryPage.getEmbargoDate());
    }

    @Test
    @Order(2)
    void releasePatchedVersions(TestUtils setup, TestReference testReference) throws Exception
    {
        // The release notes located outside of the Release Notes application data are ignored.
        for (String patchedVersion : List.of(FIRST_PATCHED_VERSION, LAST_PATCHED_VERSION)) {
            DocumentReference otherReleaseNote = createReleaseNote(setup,
                new DocumentReference("ReleaseNote " + patchedVersion, testReference.getLastSpaceReference()),
                patchedVersion);
            release(setup, otherReleaseNote, OTHER_RELEASE_DATE);
        }
        SecurityAdvisoryViewPage advisoryPage = SecurityAdvisoryViewPage.gotoPage(advisoryReference);
        assertEquals(Map.of(FIRST_PATCHED_VERSION, false, LAST_PATCHED_VERSION, false),
            advisoryPage.getPatchedVersions(PACKAGE_ID));
        assertEquals(Optional.empty(), advisoryPage.getEmbargoDate());

        DocumentReference firstReleaseNote = createReleaseNote(setup, FIRST_PATCHED_VERSION);
        DocumentReference lastReleaseNote = createReleaseNote(setup, LAST_PATCHED_VERSION);

        release(setup, firstReleaseNote, FIRST_RELEASE_DATE);
        advisoryPage = SecurityAdvisoryViewPage.gotoPage(advisoryReference);
        assertEquals(Map.of(FIRST_PATCHED_VERSION, true, LAST_PATCHED_VERSION, false),
            advisoryPage.getPatchedVersions(PACKAGE_ID));
        // The embargo date is computed only once all the patched versions are released.
        assertEquals(Optional.empty(), advisoryPage.getEmbargoDate());

        release(setup, lastReleaseNote, LAST_RELEASE_DATE);
        advisoryPage = SecurityAdvisoryViewPage.gotoPage(advisoryReference);
        assertEquals(Map.of(FIRST_PATCHED_VERSION, true, LAST_PATCHED_VERSION, true),
            advisoryPage.getPatchedVersions(PACKAGE_ID));
        // The embargo starts with the release of the last patched version.
        assertEquals(Optional.of(LAST_RELEASE_DATE.plusDays(EMBARGO_DAYS)), advisoryPage.getEmbargoDate());
        // Even though the embargo date is already reached, the advisory is marked disclosable only by the scheduler.
        assertEquals(ANNOUNCED, advisoryPage.getStatus());
        assertFalse(advisoryPage.canMarkDisclosed());
    }

    @Test
    @Order(3)
    void markDisclosableOnceEmbargoDateIsReached(TestUtils setup, TestReference testReference) throws Exception
    {
        // A second announced advisory, whose patched version is released today, so that its embargo date is not
        // reached yet.
        String recentPatchedVersion = "42.3.0";
        LocalDate recentReleaseDate = LocalDate.now();
        recentAdvisoryReference = new DocumentReference("RecentAdvisory", testReference.getLastSpaceReference());
        setup.rest().savePage(recentAdvisoryReference, "", RECENT_ADVISORY_TITLE);
        Object recentAdvisory = setup.rest().object(recentAdvisoryReference, SecurityAdvisoryViewPage.ADVISORY_CLASS);
        recentAdvisory.withProperties(property(STATUS_PROPERTY, ANNOUNCED.name()), property("computeEmbargo", 1));
        setup.rest().add(recentAdvisory);
        addImpactedPackage(setup, recentAdvisoryReference, PACKAGE_ID, List.of(), recentPatchedVersion);
        release(setup, createReleaseNote(setup, recentPatchedVersion), recentReleaseDate);

        new SecurityAdvisorySchedulerJobs().triggerDisclosableComputation();

        SecurityAdvisoryViewPage advisoryPage =
            SecurityAdvisoryViewPage.gotoPage(advisoryReference).reloadUntilStatus(DISCLOSABLE);
        assertTrue(advisoryPage.canMarkDisclosed());

        advisoryPage = SecurityAdvisoryViewPage.gotoPage(recentAdvisoryReference);
        assertEquals(Optional.of(recentReleaseDate.plusDays(EMBARGO_DAYS)), advisoryPage.getEmbargoDate());
        assertEquals(ANNOUNCED, advisoryPage.getStatus());
        assertFalse(advisoryPage.canMarkDisclosed());

        // An advisory is held by a single entry: setting by hand the link of another entry to it is refused.
        setAdvisoryLink(setup, advisoryReference, ADVISORY_LINK);
        PutMethod refusedUpdate = updateAdvisoryLink(setup, recentAdvisoryReference, ADVISORY_LINK);
        try {
            assertEquals(500, refusedUpdate.getStatusCode());
            assertTrue(refusedUpdate.getResponseBodyAsString().contains("The advisory [" + ADVISORY_LINK
                + "] is already held by [" + advisoryReference + "]"), refusedUpdate.getResponseBodyAsString());
        } finally {
            refusedUpdate.releaseConnection();
        }
        assertEquals("", getAdvisoryLink(setup, recentAdvisoryReference));
        assertEquals(ADVISORY_LINK, getAdvisoryLink(setup, advisoryReference));

        // An administrator can import again from GitHub the advisory of an entry linked to it.
        advisoryPage = SecurityAdvisoryViewPage.gotoPage(advisoryReference);
        assertTrue(advisoryPage.hasReimportAction());
        assertTrue(advisoryPage.isReimportEnabled());
        assertEquals("Import the advisory again from GitHub, to update this entry with its latest data",
            advisoryPage.getReimportHint());
        assertFalse(SecurityAdvisoryViewPage.gotoPage(recentAdvisoryReference).hasReimportAction());

        // The import would leave unchanged an entry preventing the override of its data: the action is disabled.
        Object recentAdvisoryObject =
            setup.rest().object(recentAdvisoryReference, SecurityAdvisoryViewPage.ADVISORY_CLASS);
        recentAdvisoryObject.withProperties(property(ADVISORY_LINK_PROPERTY, OTHER_ADVISORY_LINK),
            property("preventOverride", 1));
        setup.rest().update(recentAdvisoryObject);
        advisoryPage = SecurityAdvisoryViewPage.gotoPage(recentAdvisoryReference);
        assertTrue(advisoryPage.hasReimportAction());
        assertFalse(advisoryPage.isReimportEnabled());
        assertEquals("This entry cannot be imported again from GitHub, since it prevents its data from being "
            + "overridden", advisoryPage.getReimportHint());
    }

    @Test
    @Order(4)
    void discloseAdvisory()
    {
        SecurityAdvisoryViewPage advisoryPage = SecurityAdvisoryViewPage.gotoPage(advisoryReference).markDisclosed();
        assertEquals(ADVISORY_TITLE, advisoryPage.getDocumentTitle());
        assertEquals(DISCLOSED, advisoryPage.getStatus());
        assertEquals(DISCLOSED_ENTRIES_SPACE, advisoryPage.getAdvisoryReference().getLastSpaceReference());
        // The disclosed entries are not imported any longer.
        assertFalse(advisoryPage.hasReimportAction());

        // The home page lists only the disclosed advisories by default, and not the recent one, which is announced. The
        // default status filter is displayed in the status column, so that it can be removed from there.
        SecurityAdvisoryHomePage homePage = SecurityAdvisoryHomePage.gotoPage();
        TableLayoutElement tableLayout = homePage.getAdvisories().getTableLayout();
        assertEquals(1, tableLayout.countRows());
        tableLayout.assertRow(TITLE_COLUMN, ADVISORY_TITLE);
        assertEquals(List.of("disclosed"), tableLayout.getFilterValues(STATUS_COLUMN));
        // The row of the advisory lists all its impacted packages, each with its affected version ranges and its
        // patched versions, and the patched versions of all its packages, each version once.
        assertEquals(List.of(
            new ImpactedPackage(PACKAGE_ID, AFFECTED_RANGES, List.of(FIRST_PATCHED_VERSION, LAST_PATCHED_VERSION)),
            new ImpactedPackage(SECOND_PACKAGE_ID, SECOND_PACKAGE_AFFECTED_RANGES, List.of(LAST_PATCHED_VERSION))),
            homePage.getImpactedPackages(1));
        assertEquals(List.of(FIRST_PATCHED_VERSION, LAST_PATCHED_VERSION), homePage.getPatchedVersions(1));

        // Without the status filter, the other advisories are listed too, while the page holding the advisory before
        // its disclosure, which now redirects to the published page, is not.
        homePage.removeAdvisoriesColumnFilter(STATUS_COLUMN);
        tableLayout.waitUntilRowCountEqualsTo(2);
        assertEquals(List.of(), tableLayout.getFilterValues(STATUS_COLUMN));
        tableLayout.assertRow(TITLE_COLUMN, ADVISORY_TITLE);
        tableLayout.assertRow(TITLE_COLUMN, RECENT_ADVISORY_TITLE);

        // Filtering on its second impacted package, which is not impacted by the recent advisory, lists back only the
        // disclosed advisory.
        homePage.filterAdvisoriesByPackage(SECOND_PACKAGE_ID);
        tableLayout.waitUntilRowCountEqualsTo(1);
        tableLayout.assertRow(TITLE_COLUMN, ADVISORY_TITLE);
    }

    @Test
    @Order(5)
    void discloseAdvisoryFromTheObjectEditor(TestUtils setup, TestReference testReference) throws Exception
    {
        DocumentReference entry = new DocumentReference("ObjectEditorAdvisory", testReference.getLastSpaceReference());
        setup.rest().savePage(entry, "", OBJECT_EDITOR_ADVISORY_TITLE);
        Object advisory = setup.rest().object(entry, SecurityAdvisoryViewPage.ADVISORY_CLASS);
        advisory.withProperties(property(STATUS_PROPERTY, ANNOUNCED.name()));
        setup.rest().add(advisory);

        // As with the disclose button, only a disclosable advisory can be disclosed.
        ObjectEditPage objectEditor = ObjectEditPage.gotoPage(entry);
        objectEditor.getObjectsOfClass(SecurityAdvisoryViewPage.ADVISORY_CLASS).get(0)
            .setPropertyValue(STATUS_PROPERTY, DISCLOSED.name());
        objectEditor.clickSaveAndView(false);
        objectEditor.waitForNotificationErrorMessage(
            "cannot be disclosed from the state [ANNOUNCED]: only a disclosable advisory can be disclosed.");
        objectEditor.clickCancel();
        assertEquals(ANNOUNCED, new SecurityAdvisoryViewPage().getStatus());

        advisory = setup.rest().object(entry, SecurityAdvisoryViewPage.ADVISORY_CLASS);
        advisory.withProperties(property(STATUS_PROPERTY, DISCLOSABLE.name()));
        setup.rest().update(advisory);

        // Disclosing it from the object editor publishes it, as the disclose button does.
        objectEditor = ObjectEditPage.gotoPage(entry);
        objectEditor.getObjectsOfClass(SecurityAdvisoryViewPage.ADVISORY_CLASS).get(0)
            .setPropertyValue(STATUS_PROPERTY, DISCLOSED.name());
        objectEditor.clickSaveAndView();
        // The entry now redirects to the published page.
        SecurityAdvisoryViewPage advisoryPage = SecurityAdvisoryViewPage.gotoPage(entry);
        assertEquals(OBJECT_EDITOR_ADVISORY_TITLE, advisoryPage.getDocumentTitle());
        assertEquals(DISCLOSED, advisoryPage.getStatus());
        assertEquals(new DocumentReference(entry.getName(), DISCLOSED_ENTRIES_SPACE),
            advisoryPage.getAdvisoryReference());
    }

    @Test
    @Order(6)
    void warnAboutSecurityEntriesOpenToAllUsers()
    {
        // No right restricts the access to the advisories on the test instance, so the home page warns about it, with a
        // link to the rights editor of their space.
        SecurityAdvisoryHomePage homePage = SecurityAdvisoryHomePage.gotoPage();
        assertTrue(homePage.hasSecurityEntriesAccessWarning());

        homePage.clickSecurityEntriesAccessWarningLink().getRightsTable();
        ViewPage rightsPage = new ViewPage();
        assertEquals("admin", rightsPage.getMetaDataValue("action"));
        assertEquals("SecurityAdvisoryApplication.SecurityEntries", rightsPage.getMetaDataValue("space"));
    }

    @Test
    @Order(7)
    void restrictConfigurationToAdministrators(TestUtils setup, TestReference testReference) throws Exception
    {
        setup.loginAsSuperAdmin();
        String userName = testReference.getLastSpaceReference().getName() + "User";
        String password = "pass";
        setup.createUser(userName, password, null);

        DocumentReference configuration = new DocumentReference("xwiki", CODE_SPACE, "Configuration");
        DocumentReference macros = new DocumentReference("xwiki", CODE_SPACE, "SecurityAdvisoryMacros");
        UsernamePasswordCredentials adminCredentials = setup.getDefaultCredentials();
        setup.setDefaultCredentials(userName, password);
        try {
            // The configuration holds the GitHub tokens: only the administrators can view it.
            assertEquals(UNAUTHORIZED, getStatus(setup.rest().executeGet(configuration)));

            // The technical pages of the application stay visible, but only the administrators can edit them.
            assertEquals(200, getStatus(setup.rest().executeGet(macros)));
            Page page = setup.rest().page(macros);
            page.setContent("Rewritten");
            assertEquals(UNAUTHORIZED,
                getStatus(setup.rest().executePut(PageResource.class, page, setup.rest().toElements(macros))));
        } finally {
            setup.setDefaultCredentials(adminCredentials);
        }

        // Only the administrators can import an advisory again from GitHub.
        setup.login(userName, password);
        assertFalse(SecurityAdvisoryViewPage.gotoPage(recentAdvisoryReference).hasReimportAction());
    }

    private static void setAdvisoryLink(TestUtils setup, DocumentReference advisory, String link) throws Exception
    {
        assertEquals(202, getStatus(updateAdvisoryLink(setup, advisory, link)));
    }

    private static PutMethod updateAdvisoryLink(TestUtils setup, DocumentReference advisory, String link)
        throws Exception
    {
        Object advisoryObject = setup.rest().object(advisory, SecurityAdvisoryViewPage.ADVISORY_CLASS);
        advisoryObject.withProperties(property(ADVISORY_LINK_PROPERTY, link));
        return setup.rest().executePut(ObjectResource.class, advisoryObject,
            setup.rest().toElements(new ObjectReference(SecurityAdvisoryViewPage.ADVISORY_CLASS + "[0]", advisory)));
    }

    private static String getAdvisoryLink(TestUtils setup, DocumentReference advisory) throws Exception
    {
        Object advisoryObject =
            setup.rest().get(new ObjectReference(SecurityAdvisoryViewPage.ADVISORY_CLASS + "[0]", advisory));
        return advisoryObject.getProperties().stream()
            .filter(property -> ADVISORY_LINK_PROPERTY.equals(property.getName()))
            .map(Property::getValue)
            .findFirst()
            .orElse("");
    }

    private static int getStatus(HttpMethod method)
    {
        try {
            return method.getStatusCode();
        } finally {
            method.releaseConnection();
        }
    }

    private static void addImpactedPackage(TestUtils setup, DocumentReference advisory, String packageId,
        List<String> affectedRanges, String... patchedVersions) throws Exception
    {
        // The commas of the version ranges are escaped, since they also separate the values of the list properties.
        String ranges =
            affectedRanges.stream().map(range -> range.replace(",", "\\,")).collect(Collectors.joining("|"));
        Object impactedPackage = setup.rest().object(advisory, SecurityAdvisoryViewPage.IMPACTED_PACKAGE_CLASS);
        impactedPackage.withProperties(property("ecosystem", "maven"), property("packageId", packageId),
            property("vulnerableVersionRange", ranges), property("patchedVersions", String.join("|", patchedVersions)));
        setup.rest().add(impactedPackage);
    }

    /**
     * Create the release note of a version that is not released yet, where the Release Notes application stores it.
     */
    private static DocumentReference createReleaseNote(TestUtils setup, String version) throws Exception
    {
        return createReleaseNote(setup,
            new DocumentReference("xwiki", List.of("ReleaseNotes", "Data", PRODUCT, version), "WebHome"), version);
    }

    /**
     * Create, in the given document, the release note of a version that is not released yet.
     */
    private static DocumentReference createReleaseNote(TestUtils setup, DocumentReference releaseNote, String version)
        throws Exception
    {
        setup.rest().savePage(releaseNote, "", PRODUCT + " " + version);
        Object releaseNoteObject = setup.rest().object(releaseNote, RELEASE_NOTE_CLASS);
        releaseNoteObject.withProperties(property("product", PRODUCT), property("version", version),
            property("released", 0));
        setup.rest().add(releaseNoteObject);
        return releaseNote;
    }

    /**
     * Mark the version of the given release note as released, which is what the advisories listen to.
     */
    private static void release(TestUtils setup, DocumentReference releaseNote, LocalDate releaseDate)
        throws Exception
    {
        Object releaseNoteObject = setup.rest().object(releaseNote, RELEASE_NOTE_CLASS);
        releaseNoteObject.withProperties(property("released", 1),
            property("date", releaseDate.format(RELEASE_DATE_FORMAT)));
        setup.rest().update(releaseNoteObject);
    }
}
