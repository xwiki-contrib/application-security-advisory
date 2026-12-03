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
package org.xwiki.contrib.securityadvisory.internal.github;

import java.io.IOException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.hc.client5.http.impl.classic.BasicHttpClientResponseHandler;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.io.HttpClientResponseHandler;

/**
 * Read a response of the GitHub REST API: its body, and the URL of the next page of results that GitHub gives in the
 * {@code Link} header of a paginated response.
 *
 * @version $Id$
 * @since 2.3.3
 */
public class GithubResponseHandler implements HttpClientResponseHandler<GithubResponse>
{
    private static final String LINK_HEADER = "Link";

    private static final Pattern NEXT_PATTERN = Pattern.compile("<([^>]*)>;\\s*rel=\"next\"");

    private final BasicHttpClientResponseHandler contentHandler = new BasicHttpClientResponseHandler();

    @Override
    public GithubResponse handleResponse(ClassicHttpResponse response) throws IOException
    {
        // Fails with an HttpResponseException when the status isn't a success.
        String content = this.contentHandler.handleResponse(response);
        return new GithubResponse(content, getNextPage(response));
    }

    private String getNextPage(ClassicHttpResponse response)
    {
        Header linkHeader = response.getFirstHeader(LINK_HEADER);
        if (linkHeader != null) {
            Matcher matcher = NEXT_PATTERN.matcher(linkHeader.getValue());
            if (matcher.find()) {
                return matcher.group(1);
            }
        }
        return null;
    }
}
