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

import org.apache.commons.lang3.StringUtils;
import org.xwiki.cache.Cache;
import org.xwiki.cache.CacheException;
import org.xwiki.cache.CacheManager;
import org.xwiki.cache.config.LRUCacheConfiguration;
import org.xwiki.component.annotation.Component;
import org.xwiki.component.phase.Disposable;
import org.xwiki.component.phase.Initializable;
import org.xwiki.component.phase.InitializationException;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryConfiguration;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;

/**
 * Find the package repository serving an impacted package, among the repositories configured for its ecosystem:
 * packages of a same ecosystem aren't all published to the same repository.
 *
 * @version $Id$
 * @since 2.4.0
 */
@Component(roles = PackageRepositoryFinder.class)
@Singleton
public class PackageRepositoryFinder implements Initializable, Disposable
{
    /**
     * The only ecosystem whose repositories can be checked.
     */
    public static final String MAVEN = "maven";

    /**
     * How long, in seconds, a package not found stays not found without checking again: the readiness of an advisory
     * is computed each time it's displayed, and a patched version is usually released some time after the advisory is
     * completed.
     */
    private static final int NOT_FOUND_LIFESPAN = 600;

    /**
     * The number of packages whose repository, or absence of repository, is kept: the packages of the advisories that
     * are checked.
     */
    private static final int CACHE_SIZE = 1000;

    private static final String CACHE_ID_PREFIX = "securityadvisory.cve.packagerepository.";

    private static final String SLASH = "/";

    private static final String VERSIONS_SEPARATOR = ",";

    private static final String COORDINATES_SEPARATOR = ":";

    @Inject
    private SecurityAdvisoryConfiguration configuration;

    @Inject
    private HttpResourceChecker resourceChecker;

    @Inject
    private CacheManager cacheManager;

    /**
     * The repository found for each package and list of repositories: it doesn't change once found.
     */
    private Cache<String> foundCache;

    /**
     * The packages and lists of repositories for which no repository was found, until a patched version is released.
     */
    private Cache<Boolean> notFoundCache;

    @Override
    public void initialize() throws InitializationException
    {
        try {
            this.foundCache = this.cacheManager.createNewCache(new LRUCacheConfiguration(CACHE_ID_PREFIX + "found",
                CACHE_SIZE));
            LRUCacheConfiguration notFoundConfiguration =
                new LRUCacheConfiguration(CACHE_ID_PREFIX + "notfound", CACHE_SIZE);
            notFoundConfiguration.getLRUEvictionConfiguration().setLifespan(NOT_FOUND_LIFESPAN);
            this.notFoundCache = this.cacheManager.createNewCache(notFoundConfiguration);
        } catch (CacheException e) {
            throw new InitializationException("Failed to create the caches of the package repositories", e);
        }
    }

    @Override
    public void dispose()
    {
        if (this.foundCache != null) {
            this.foundCache.dispose();
        }
        if (this.notFoundCache != null) {
            this.notFoundCache.dispose();
        }
    }

    /**
     * @param impactedPackage the package to find the repository of
     * @return {@code true} if the repositories of the ecosystem of the package can be checked
     */
    public boolean isSupported(ImpactedPackage impactedPackage)
    {
        return MAVEN.equalsIgnoreCase(impactedPackage.ecosystem())
            && StringUtils.countMatches(impactedPackage.packageName(), COORDINATES_SEPARATOR) == 1;
    }

    /**
     * @param impactedPackage the package to find the repository of
     * @return the URL of the first configured repository serving one of the patched versions of the package, or
     *     {@link Optional#empty()} if none serves any of them
     */
    public Optional<String> find(ImpactedPackage impactedPackage)
    {
        if (!isSupported(impactedPackage) || impactedPackage.patchedVersions() == null) {
            return Optional.empty();
        }
        List<String> repositories = this.configuration.getPackageRepositories(impactedPackage.ecosystem());
        String key = String.join("|", impactedPackage.packageName(),
            String.join(VERSIONS_SEPARATOR, impactedPackage.patchedVersions()),
            String.join(VERSIONS_SEPARATOR, repositories));
        Optional<String> repository = Optional.ofNullable(this.foundCache.get(key));
        if (repository.isEmpty() && this.notFoundCache.get(key) == null) {
            repository = lookUp(impactedPackage, repositories);
            if (repository.isPresent()) {
                this.foundCache.set(key, repository.get());
            } else {
                this.notFoundCache.set(key, Boolean.TRUE);
            }
        }
        return repository;
    }

    private Optional<String> lookUp(ImpactedPackage impactedPackage, List<String> repositories)
    {
        String groupId = StringUtils.substringBefore(impactedPackage.packageName(), COORDINATES_SEPARATOR);
        String artifactId = StringUtils.substringAfter(impactedPackage.packageName(), COORDINATES_SEPARATOR);
        for (String repository : repositories) {
            String repositoryURL = StringUtils.removeEnd(repository.trim(), SLASH);
            for (String version : impactedPackage.patchedVersions()) {
                if (StringUtils.isNotBlank(version)) {
                    String pomURL = String.join(SLASH, repositoryURL, groupId.replace('.', '/'), artifactId,
                        version.trim(), artifactId + '-' + version.trim() + ".pom");
                    if (exists(pomURL)) {
                        return Optional.of(repositoryURL);
                    }
                }
            }
        }
        return Optional.empty();
    }

    private boolean exists(String url)
    {
        try {
            return this.resourceChecker.exists(URI.create(url));
        } catch (IllegalArgumentException e) {
            // A version or a repository URL with characters not allowed in a URL cannot be served.
            return false;
        }
    }
}
