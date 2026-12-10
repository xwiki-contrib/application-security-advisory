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

/**
 * An entry of the {@code versions} of an affected product in a CVE record.
 *
 * @param version the first version of the range, or the single version concerned when there is no upper bound
 * @param lessThan the first version after the range, or {@code null}
 * @param lessThanOrEqual the last version of the range, or {@code null}
 *
 * @version $Id$
 * @since 2.3.4
 */
public record CveVersionRange(String version, String lessThan, String lessThanOrEqual)
{
}
