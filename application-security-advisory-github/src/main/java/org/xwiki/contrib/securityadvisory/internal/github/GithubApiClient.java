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

import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.SecurityAdvisoryException;

import jakarta.inject.Singleton;

/**
 * Perform the requests to the GitHub REST API.
 *
 * @version $Id$
 * @since 2.3.3
 */
@Component(roles = GithubApiClient.class)
@Singleton
public class GithubApiClient
{
    private static final String HEADER_ACCEPT = "application/vnd.github+json";

    private static final String GITHUB_API_TOKEN_HEADER = "Bearer %s";

    /**
     * Get the given URL of the GitHub REST API.
     *
     * @param url the URL to get
     * @param token the GitHub token to authenticate the request with
     * @return the body of the response, and the URL of the next page of results if there is one
     * @throws SecurityAdvisoryException if the request fails or GitHub answers with an error status
     */
    public GithubResponse get(String url, String token) throws SecurityAdvisoryException
    {
        HttpGet getMethod = new HttpGet(url);
        getMethod.addHeader("Accept", HEADER_ACCEPT);
        getMethod.addHeader("Authorization", String.format(GITHUB_API_TOKEN_HEADER, token));
        getMethod.addHeader("User-Agent", "XWiki Security Advisory Application");
        getMethod.addHeader("X-GitHub-Api-Version", "2026-03-10");
        try (CloseableHttpClient httpclient = HttpClients.createDefault()) {
            return httpclient.execute(getMethod, new GithubResponseHandler());
        } catch (IOException e) {
            throw new SecurityAdvisoryException(String.format("Error when trying to access [%s]", url), e);
        }
    }
}
