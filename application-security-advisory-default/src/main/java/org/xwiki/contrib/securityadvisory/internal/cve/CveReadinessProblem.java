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

import java.util.List;

/**
 * A reason why a security advisory cannot be exported as a CVE record.
 *
 * @param key the suffix of the translation key describing the problem, after
 *     {@code securityadvisoryapplication.cve.readiness.}
 * @param parameters the parameters of the translation, e.g. the name of the package concerned
 *
 * @version $Id$
 * @since 2.3.4
 */
public record CveReadinessProblem(String key, List<String> parameters)
{
    /**
     * The prefix of the translation keys of the problems.
     */
    public static final String TRANSLATION_PREFIX = "securityadvisoryapplication.cve.readiness.";

    /**
     * @return the full translation key describing the problem
     */
    public String translationKey()
    {
        return TRANSLATION_PREFIX + this.key;
    }
}
