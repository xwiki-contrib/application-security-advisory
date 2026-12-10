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

import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.xwiki.model.reference.DocumentReference;
import org.xwiki.user.UserReference;

/**
 * Represents a security advisory.
 *
 * @version $Id$
 * @since 1.0
 */
public class SecurityAdvisory
{
    /**
     * Possible states of the advisory.
     *
     * @version $Id$
     * @since 1.0
     */
    public enum State
    {
        /**
         * When the advisory is still in writing process.
         */
        DRAFT,

        /**
         * When the advisory has been completed but is not announced internally or externally.
         */
        COMPLETED,

        /**
         * When the advisory has been announced internally, but not disclosed.
         */
        ANNOUNCED,

        /**
         * When the advisory has been announced and the embargo time is finished.
         */
        DISCLOSABLE,

        /**
         * When the advisory has been publicly disclosed and a CVE has been created for it.
         */
        DISCLOSED,

        /**
         * When the advisory has been discarded for some reasons but the data need to be kept.
         */
        DISCARDED
    };

    private final DocumentReference holderReference;
    private List<ImpactedPackage> vulnerablePackages = new ArrayList<>();
    private Date embargoDate;
    private boolean computeEmbargoDate;
    private State state;
    private String cveId;
    private UserReference author;
    private String title;
    private String content;
    private String product;
    private String severity;
    private double cvssScore = -1;
    private String advisoryLink;
    private UserReference assignee;
    private List<ExternalUser> externalUsers = new ArrayList<>();
    private String cveDescription;
    private List<Weakness> weaknesses = new ArrayList<>();
    private List<Credit> credits = new ArrayList<>();
    private List<AdvisoryReference> references = new ArrayList<>();
    private String sourceRepository;
    private String workaround;
    private String solution;
    private String configuration;

    /**
     * Default constructor.
     * @param documentReference the reference of the document containing the advisory data
     */
    public SecurityAdvisory(DocumentReference documentReference)
    {
        this.holderReference = documentReference;
    }

    /**
     * @return the reference of the document containing the advisory data
     */
    public DocumentReference getHolderReference()
    {
        return holderReference;
    }

    /**
     * @return the embargo date or {@code null} if not yet computed
     */
    public Date getEmbargoDate()
    {
        return embargoDate;
    }

    /**
     * @param embargoDate the date of the embargo for this advisory
     * @return the current instance
     */
    public SecurityAdvisory setEmbargoDate(Date embargoDate)
    {
        this.embargoDate = embargoDate;
        return this;
    }

    /**
     * @return {@code true} if the {@link #getEmbargoDate()} should be automatically computed, {@code false} otherwise
     */
    public boolean isComputeEmbargoDate()
    {
        return computeEmbargoDate;
    }

    /**
     * @param computeEmbargoDate {@code true} if the {@link #getEmbargoDate()} should be automatically computed,
     *                           {@code false} otherwise
     * @return the current instance
     */
    public SecurityAdvisory setComputeEmbargoDate(boolean computeEmbargoDate)
    {
        this.computeEmbargoDate = computeEmbargoDate;
        return this;
    }

    /**
     * @return the state of the advisory
     */
    public State getState()
    {
        return state;
    }

    /**
     * @param state the state of the advisory
     * @return the current instance
     */
    public SecurityAdvisory setState(State state)
    {
        this.state = state;
        return this;
    }

    /**
     * @return the actual CVE ID if a CVE has been issued
     */
    public String getCveId()
    {
        return cveId;
    }

    /**
     * @param cveId the CVE identifier
     * @return the current instance
     */
    public SecurityAdvisory setCveId(String cveId)
    {
        this.cveId = cveId;
        return this;
    }

    /**
     * @return the author of the advisory
     */
    public UserReference getAuthor()
    {
        return author;
    }

    /**
     * @param author the author of the advisory
     * @return the current instance
     */
    public SecurityAdvisory setAuthor(UserReference author)
    {
        this.author = author;
        return this;
    }

    /**
     * @return the title of the advisory
     */
    public String getTitle()
    {
        return title;
    }

    /**
     * @param title the title of the advisory
     * @return the current instance
     */
    public SecurityAdvisory setTitle(String title)
    {
        this.title = title;
        return this;
    }

    /**
     * @return the content of the advisory
     */
    public String getContent()
    {
        return content;
    }

    /**
     * @param content the content of the advisory
     * @return the current instance
     */
    public SecurityAdvisory setContent(String content)
    {
        this.content = content;
        return this;
    }

    /**
     * @return the name of the product this advisory targets
     */
    public String getProduct()
    {
        return product;
    }

    /**
     * Define the product this advisory targets.
     *
     * @param product the name of the product this advisory targets
     * @return the current instance
     */
    public SecurityAdvisory setProduct(String product)
    {
        this.product = product;
        return this;
    }

    /**
     * @return the severity of the advisory
     */
    public String getSeverity()
    {
        return severity;
    }

    /**
     * @param severity the severity of the advisory
     * @return the current instance
     */
    public SecurityAdvisory setSeverity(String severity)
    {
        this.severity = severity;
        return this;
    }

    /**
     * @return a link to the advisory
     */
    public String getAdvisoryLink()
    {
        return advisoryLink;
    }

    /**
     * @param advisoryLink a link to the advisory
     * @return the current instance
     */
    public SecurityAdvisory setAdvisoryLink(String advisoryLink)
    {
        this.advisoryLink = advisoryLink;
        return this;
    }

    /**
     * Compute if the advisory should be made disclosable. This should happen when the advisory is
     * {@link State#ANNOUNCED} and the embargo date is over.
     *
     * @return {@code true} if the advisory can be disclosed.
     */
    public boolean isDisclosable()
    {
        return getState() == State.ANNOUNCED
            && getEmbargoDate() != null
            && Instant.now().isAfter(getEmbargoDate().toInstant());
    }

    /**
     * @return the CVSS score corresponding to the severity vector.
     * @since 2.0
     */
    public double getCvssScore()
    {
        return cvssScore;
    }

    /**
     * @param cvssScore see {@link #getCvssScore()}.
     * @return the current instance
     * @since 2.0
     */
    public SecurityAdvisory setCvssScore(double cvssScore)
    {
        this.cvssScore = cvssScore;
        return this;
    }

    /**
     * @return the list of vulnerable packages.
     * @since 2.0
     */
    public List<ImpactedPackage> getVulnerablePackages()
    {
        return vulnerablePackages;
    }

    /**
     * @param vulnerablePackages see {@link #getVulnerablePackages()}
     * @return the current instance
     * @since 2.0
     */
    public SecurityAdvisory setVulnerablePackages(
        List<ImpactedPackage> vulnerablePackages)
    {
        this.vulnerablePackages = vulnerablePackages;
        return this;
    }

    /**
     * @return the user in charge of the advisory, or {@code null} if nobody is assigned yet
     * @since 2.3.0
     */
    public UserReference getAssignee()
    {
        return assignee;
    }

    /**
     * @param assignee see {@link #getAssignee()}
     * @return the current instance
     * @since 2.3.0
     */
    public SecurityAdvisory setAssignee(UserReference assignee)
    {
        this.assignee = assignee;
        return this;
    }

    /**
     * The users of the external system the advisory was imported from that are involved in the advisory, ordered by
     * priority for being the assignee: the first one mapped to an XWiki user becomes the assignee.
     *
     * @return the external users involved in the advisory, by order of priority
     * @since 2.3.0
     */
    public List<ExternalUser> getExternalUsers()
    {
        return externalUsers;
    }

    /**
     * @param externalUsers see {@link #getExternalUsers()}
     * @return the current instance
     * @since 2.3.0
     */
    public SecurityAdvisory setExternalUsers(List<ExternalUser> externalUsers)
    {
        this.externalUsers = externalUsers;
        return this;
    }

    /**
     * The short plain-text summary of the vulnerability written for the CVE record, distinct from the advisory content.
     *
     * @return the CVE description, or {@code null} if it hasn't been written
     * @since 2.3.4
     */
    public String getCveDescription()
    {
        return cveDescription;
    }

    /**
     * @param cveDescription see {@link #getCveDescription()}
     * @return the current instance
     * @since 2.3.4
     */
    public SecurityAdvisory setCveDescription(String cveDescription)
    {
        this.cveDescription = cveDescription;
        return this;
    }

    /**
     * The weaknesses (CWE) the vulnerability belongs to.
     *
     * @return the weaknesses of the vulnerability
     * @since 2.3.4
     */
    public List<Weakness> getWeaknesses()
    {
        return weaknesses;
    }

    /**
     * @param weaknesses see {@link #getWeaknesses()}
     * @return the current instance
     * @since 2.3.4
     */
    public SecurityAdvisory setWeaknesses(List<Weakness> weaknesses)
    {
        this.weaknesses = weaknesses;
        return this;
    }

    /**
     * The people or organizations acknowledged in the CVE record.
     *
     * @return the credits of the advisory
     * @since 2.3.4
     */
    public List<Credit> getCredits()
    {
        return credits;
    }

    /**
     * @param credits see {@link #getCredits()}
     * @return the current instance
     * @since 2.3.4
     */
    public SecurityAdvisory setCredits(List<Credit> credits)
    {
        this.credits = credits;
        return this;
    }

    /**
     * The links entered to describe the vulnerability in the CVE record: the patches, the issues and custom links. The
     * links to the source advisory and to the public page are not part of them.
     *
     * @return the references of the advisory
     * @since 2.3.4
     */
    public List<AdvisoryReference> getReferences()
    {
        return references;
    }

    /**
     * @param references see {@link #getReferences()}
     * @return the current instance
     * @since 2.3.4
     */
    public SecurityAdvisory setReferences(List<AdvisoryReference> references)
    {
        this.references = references;
        return this;
    }

    /**
     * The URL of the source code repository of the product, e.g. {@code https://github.com/xwiki/xwiki-platform}.
     *
     * @return the URL of the source repository, or {@code null} if it's unknown
     * @since 2.3.4
     */
    public String getSourceRepository()
    {
        return sourceRepository;
    }

    /**
     * @param sourceRepository see {@link #getSourceRepository()}
     * @return the current instance
     * @since 2.3.4
     */
    public SecurityAdvisory setSourceRepository(String sourceRepository)
    {
        this.sourceRepository = sourceRepository;
        return this;
    }

    /**
     * How to protect an instance without upgrading, as plain text.
     *
     * @return the workaround, or {@code null} if there is none
     * @since 2.3.4
     */
    public String getWorkaround()
    {
        return workaround;
    }

    /**
     * @param workaround see {@link #getWorkaround()}
     * @return the current instance
     * @since 2.3.4
     */
    public SecurityAdvisory setWorkaround(String workaround)
    {
        this.workaround = workaround;
        return this;
    }

    /**
     * How to fix the vulnerability, as plain text.
     *
     * @return the solution, or {@code null} if there is none
     * @since 2.3.4
     */
    public String getSolution()
    {
        return solution;
    }

    /**
     * @param solution see {@link #getSolution()}
     * @return the current instance
     * @since 2.3.4
     */
    public SecurityAdvisory setSolution(String solution)
    {
        this.solution = solution;
        return this;
    }

    /**
     * The setup the vulnerability needs to be exploitable, such as an extension that is not bundled by default or a
     * non-default setting, as plain text.
     *
     * @return the configuration, or {@code null} if the vulnerability needs no particular setup
     * @since 2.3.4
     */
    public String getConfiguration()
    {
        return configuration;
    }

    /**
     * @param configuration see {@link #getConfiguration()}
     * @return the current instance
     * @since 2.3.4
     */
    public SecurityAdvisory setConfiguration(String configuration)
    {
        this.configuration = configuration;
        return this;
    }
}
