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

import org.apache.hc.client5.http.HttpResponseException;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.apache.hc.core5.http.message.BasicClassicHttpResponse;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Unit tests for {@link GithubResponseHandler}.
 *
 * @version $Id$
 */
class GithubResponseHandlerTest
{
    private static final String PAGE_URL = "https://api.github.com/repositories/1/security-advisories?per_page=100";

    private final GithubResponseHandler handler = new GithubResponseHandler();

    @Test
    void handleResponseWithNextPage() throws IOException
    {
        ClassicHttpResponse response = response(200, "[]");
        response.addHeader("Link", "<" + PAGE_URL + "&after=Y3Vyc29y>; rel=\"next\", "
            + "<" + PAGE_URL + "&before=Y3Vyc29y>; rel=\"prev\"");

        assertEquals(new GithubResponse("[]", PAGE_URL + "&after=Y3Vyc29y"), this.handler.handleResponse(response));
    }

    @Test
    void handleResponseOfLastPage() throws IOException
    {
        ClassicHttpResponse response = response(200, "[]");
        response.addHeader("Link", "<" + PAGE_URL + "&page=1>; rel=\"first\", <" + PAGE_URL + "&page=2>; rel=\"prev\"");

        assertEquals(new GithubResponse("[]", null), this.handler.handleResponse(response));
    }

    @Test
    void handleResponseWithoutPagination() throws IOException
    {
        assertEquals(new GithubResponse("{}", null), this.handler.handleResponse(response(200, "{}")));
    }

    @Test
    void handleErrorResponse()
    {
        ClassicHttpResponse response = response(404, "{\"message\": \"Not Found\"}");

        HttpResponseException exception =
            assertThrows(HttpResponseException.class, () -> this.handler.handleResponse(response));
        assertEquals(404, exception.getStatusCode());
    }

    private static ClassicHttpResponse response(int status, String content)
    {
        ClassicHttpResponse response = new BasicClassicHttpResponse(status);
        response.setEntity(new StringEntity(content, ContentType.APPLICATION_JSON));
        return response;
    }
}
