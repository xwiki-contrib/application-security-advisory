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

import java.util.Optional;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Tests for {@link CvssMetric}.
 *
 * @version $Id$
 */
class CvssMetricTest
{
    @Test
    void ofCvss4Vector()
    {
        String vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        assertEquals(Optional.of(new CvssMetric("cvssV4_0", "4.0", vector, 8.7, "HIGH")), CvssMetric.of(vector));
    }

    @Test
    void ofCvss31Vector()
    {
        String vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        assertEquals(Optional.of(new CvssMetric("cvssV3_1", "3.1", vector, 9.8, "CRITICAL")), CvssMetric.of(vector));
    }

    @Test
    void ofInvalidVectors()
    {
        assertEquals(Optional.empty(), CvssMetric.of(null));
        assertEquals(Optional.empty(), CvssMetric.of("AV:N/AC:L/Au:N/C:P/I:P/A:P"));
        assertEquals(Optional.empty(), CvssMetric.of("CVSS:4.0/foo"));
    }
}
