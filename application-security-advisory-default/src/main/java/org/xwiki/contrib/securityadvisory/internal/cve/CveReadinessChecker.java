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
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import org.apache.commons.lang3.StringUtils;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.AdvisoryReference;
import org.xwiki.contrib.securityadvisory.ImpactedPackage;
import org.xwiki.contrib.securityadvisory.SecurityAdvisory;

import jakarta.inject.Inject;
import jakarta.inject.Singleton;

/**
 * Tell whether a security advisory holds everything its CVE record needs, as the list of the checks it fails.
 *
 * @version $Id$
 * @since 2.3.4
 */
@Component(roles = CveReadinessChecker.class)
@Singleton
public class CveReadinessChecker
{
    /**
     * The states from which an advisory is expected to be ready for its CVE record.
     */
    public static final Set<SecurityAdvisory.State> CHECKED_STATES = EnumSet.of(SecurityAdvisory.State.COMPLETED,
        SecurityAdvisory.State.ANNOUNCED, SecurityAdvisory.State.DISCLOSABLE, SecurityAdvisory.State.DISCLOSED);

    private static final Pattern CVE_ID_PATTERN = Pattern.compile("^CVE-[0-9]{4}-[0-9]{4,19}$");

    @Inject
    private PackageRepositoryFinder packageRepositoryFinder;

    /**
     * @param advisory the advisory to check
     * @return {@code true} if the readiness of the advisory is to be reported, given its state
     */
    public boolean isChecked(SecurityAdvisory advisory)
    {
        return CHECKED_STATES.contains(advisory.getState());
    }

    /**
     * @param advisory the advisory to check
     * @return the reasons why the advisory cannot be exported as a CVE record, empty if it can
     */
    public List<CveReadinessProblem> check(SecurityAdvisory advisory)
    {
        List<CveReadinessProblem> problems = new ArrayList<>();
        if (!isChecked(advisory)) {
            problems.add(problem("notCompleted"));
        }
        checkTexts(advisory, problems);
        checkReferences(advisory, problems);
        checkClassification(advisory, problems);
        checkPackages(advisory, problems);
        return problems;
    }

    private void checkTexts(SecurityAdvisory advisory, List<CveReadinessProblem> problems)
    {
        if (StringUtils.isBlank(advisory.getCveId())) {
            problems.add(problem("missingCveId"));
        } else if (!CVE_ID_PATTERN.matcher(advisory.getCveId().trim()).matches()) {
            problems.add(new CveReadinessProblem("invalidCveId", List.of(advisory.getCveId())));
        }
        if (StringUtils.isBlank(advisory.getCveDescription())) {
            problems.add(problem("missingCveDescription"));
        }
    }

    private void checkReferences(SecurityAdvisory advisory, List<CveReadinessProblem> problems)
    {
        if (!hasReference(advisory, AdvisoryReference.Kind.PATCH)) {
            problems.add(problem("missingPatch"));
        }
        if (!hasReference(advisory, AdvisoryReference.Kind.ISSUE)) {
            problems.add(problem("missingIssue"));
        }
        if (StringUtils.isBlank(advisory.getSourceRepository())) {
            problems.add(problem("missingSourceRepository"));
        }
    }

    private void checkClassification(SecurityAdvisory advisory, List<CveReadinessProblem> problems)
    {
        if (StringUtils.isBlank(advisory.getSeverity())) {
            problems.add(problem("missingCvss"));
        } else if (CvssMetric.of(advisory.getSeverity()).isEmpty()) {
            problems.add(new CveReadinessProblem("invalidCvss", List.of(advisory.getSeverity())));
        }
        if (advisory.getWeaknesses().stream().noneMatch(weakness -> StringUtils.isNotBlank(weakness.id()))) {
            problems.add(problem("missingWeakness"));
        }
    }

    private void checkPackages(SecurityAdvisory advisory, List<CveReadinessProblem> problems)
    {
        if (advisory.getVulnerablePackages().isEmpty()) {
            problems.add(problem("missingImpactedPackage"));
        }
        for (ImpactedPackage impactedPackage : advisory.getVulnerablePackages()) {
            CveVersionRangeConverter.convert(impactedPackage, problems);
            if (!this.packageRepositoryFinder.isSupported(impactedPackage)) {
                problems.add(new CveReadinessProblem("unsupportedPackage",
                    List.of(impactedPackage.packageName(), StringUtils.defaultString(impactedPackage.ecosystem()))));
            } else if (this.packageRepositoryFinder.find(impactedPackage).isEmpty()) {
                problems.add(new CveReadinessProblem("missingPackageRepository",
                    List.of(impactedPackage.packageName())));
            }
        }
    }

    private static boolean hasReference(SecurityAdvisory advisory, AdvisoryReference.Kind kind)
    {
        return advisory.getReferences().stream()
            .anyMatch(reference -> reference.kind() == kind && StringUtils.isNotBlank(reference.url()));
    }

    private static CveReadinessProblem problem(String key)
    {
        return new CveReadinessProblem(key, List.of());
    }
}
