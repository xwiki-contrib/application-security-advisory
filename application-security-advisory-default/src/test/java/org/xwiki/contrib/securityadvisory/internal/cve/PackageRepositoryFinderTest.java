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

import java.net.URI;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link PackageRepositoryFinder}.
 *
 * @version $Id$
 */
@ComponentTest
class PackageRepositoryFinderTest
{
    private static final String CENTRAL = "https://repo.maven.apache.org/maven2";

    private static final String NEXUS = "https://nexus.xwiki.org/nexus/content/groups/public";

    @InjectMockComponents
    private PackageRepositoryFinder finder;

    @MockComponent
    private SecurityAdvisoryConfiguration configuration;

    @MockComponent
    private HttpResourceChecker resourceChecker;

    @BeforeEach
    void setUp()
    {
        when(this.configuration.getPackageRepositories("maven")).thenReturn(List.of(CENTRAL, NEXUS + "/"));
    }

    private static ImpactedPackage mavenPackage(String name, List<String> patchedVersions)
    {
        return new ImpactedPackage("maven", name, List.of("[1.0,2.0)"), patchedVersions, List.of(),
            Optional.empty());
    }

    @Test
    void findFirstRepositoryServingAPatchedVersion()
    {
        when(this.resourceChecker.exists(URI.create(NEXUS
            + "/org/xwiki/platform/xwiki-platform-release-ui/18.4.0/xwiki-platform-release-ui-18.4.0.pom")))
            .thenReturn(true);

        assertEquals(Optional.of(NEXUS), this.finder.find(
            mavenPackage("org.xwiki.platform:xwiki-platform-release-ui", List.of("17.10.9", "18.4.0"))));
    }

    @Test
    void findPreferredRepository()
    {
        when(this.resourceChecker.exists(URI.create(CENTRAL
            + "/org/xwiki/commons/xwiki-commons-xml/17.10.9/xwiki-commons-xml-17.10.9.pom"))).thenReturn(true);

        assertEquals(Optional.of(CENTRAL),
            this.finder.find(mavenPackage("org.xwiki.commons:xwiki-commons-xml", List.of("17.10.9"))));
    }

    @Test
    void findNothingWhenNoRepositoryServesThePackage()
    {
        assertEquals(Optional.empty(),
            this.finder.find(mavenPackage("org.xwiki.commons:xwiki-commons-xml", List.of("17.10.9"))));
        assertEquals(Optional.empty(), this.finder.find(mavenPackage("org.xwiki.commons:xwiki-commons-xml",
            List.of("not a version"))));
    }

    @Test
    void foundRepositoryIsKept()
    {
        URI pom = URI.create(CENTRAL + "/org/xwiki/commons/xwiki-commons-xml/17.10.9/xwiki-commons-xml-17.10.9.pom");
        ImpactedPackage impactedPackage = mavenPackage("org.xwiki.commons:xwiki-commons-xml", List.of("17.10.9"));
        when(this.resourceChecker.exists(pom)).thenReturn(true);
        this.finder.find(impactedPackage);
        when(this.resourceChecker.exists(pom)).thenReturn(false);

        assertEquals(Optional.of(CENTRAL), this.finder.find(impactedPackage));
    }

    @Test
    void isSupported()
    {
        assertTrue(this.finder.isSupported(mavenPackage("org.xwiki.commons:xwiki-commons-xml", List.of())));
        assertFalse(this.finder.isSupported(mavenPackage("xwiki-commons-xml", List.of())));
        assertFalse(this.finder.isSupported(
            new ImpactedPackage("npm", "xwiki-commons-xml", List.of(), List.of(), List.of(), Optional.empty())));
    }
}
