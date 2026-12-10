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
 * A person or an organization acknowledged in the CVE record of a security advisory for their part in the handling of
 * the vulnerability.
 *
 * @param name the name to display, e.g. the display name of the person and a link to their profile
 * @param type the role of the credited person, as defined by the CVE record format, e.g. {@code finder} or
 *     {@code remediation developer}
 *
 * @version $Id$
 * @since 2.3.4
 */
public record Credit(String name, String type)
{
}
