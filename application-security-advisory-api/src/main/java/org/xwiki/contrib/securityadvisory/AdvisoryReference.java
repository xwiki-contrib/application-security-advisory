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
package org.xwiki.contrib.securityadvisory;

/**
 * A link describing the vulnerability of a security advisory, entered for its CVE record.
 *
 * @param kind what the link points to
 * @param url the URL of the link
 * @param name an optional name for the link, used only by custom links
 *
 * @version $Id$
 * @since 2.3.4
 */
public record AdvisoryReference(Kind kind, String url, String name)
{
    /**
     * What a reference points to.
     */
    public enum Kind
    {
        /**
         * A change fixing the vulnerability, such as a commit.
         */
        PATCH,

        /**
         * The issue tracker entry of the vulnerability.
         */
        ISSUE,

        /**
         * Any other link.
         */
        CUSTOM
    }
}
