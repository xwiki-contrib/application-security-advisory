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
package org.xwiki.contrib.securityadvisory.internal.reimport;

import java.io.Serializable;
import java.util.List;
import java.util.Map;

import org.xwiki.job.AbstractRequest;

/**
 * The request used to configure the {@link AdvisoriesReimportJob}.
 *
 * @version $Id$
 * @since 2.3.4
 */
public class AdvisoriesReimportRequest extends AbstractRequest
{
    private static final long serialVersionUID = 1L;

    /**
     * Default constructor.
     */
    public AdvisoriesReimportRequest()
    {
        // Keep the job log isolated from the standard output: it is meant to be displayed to the administrator through
        // the job status in the administration.
        setStatusLogIsolated(true);
    }

    /**
     * @param id the identifier used to access the job
     * @param context the context in which the job runs: the entries are looked for in its wiki, and saved by its user
     */
    public AdvisoriesReimportRequest(List<String> id, Map<String, Serializable> context)
    {
        this();
        setId(id);
        setContext(context);
    }
}
