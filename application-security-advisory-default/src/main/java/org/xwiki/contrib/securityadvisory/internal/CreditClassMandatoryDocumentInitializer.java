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
package org.xwiki.contrib.securityadvisory.internal;

import java.util.List;

import org.xwiki.component.annotation.Component;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.LocalDocumentReference;

import com.xpn.xwiki.doc.AbstractMandatoryClassInitializer;
import com.xpn.xwiki.objects.classes.BaseClass;
import com.xpn.xwiki.objects.classes.ListClass;
import com.xpn.xwiki.objects.classes.StaticListClass;

import jakarta.inject.Named;
import jakarta.inject.Singleton;

/**
 * Mandatory class initializer for the class holding, in an advisory document, a person or an organization acknowledged
 * in the CVE record.
 *
 * @version $Id$
 * @since 2.3.4
 */
@Component
@Singleton
@Named("CreditClassMandatoryDocumentInitializer")
public class CreditClassMandatoryDocumentInitializer extends AbstractMandatoryClassInitializer
{
    /**
     * The name to display for the credited person or organization.
     */
    public static final String NAME = "name";

    /**
     * The role of the credited person or organization.
     */
    public static final String TYPE = "type";

    /**
     * The credit types defined by the CVE record format.
     */
    public static final List<String> TYPES = List.of("finder", "reporter", "analyst", "coordinator",
        "remediation developer", "remediation reviewer", "remediation verifier", "tool", "sponsor", "other");

    /**
     * Reference of the xclass.
     */
    public static final EntityReference CLASS_REFERENCE =
        new LocalDocumentReference(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CODE_SPACE_LIST,
            "SecurityAdvisoryCreditClass");

    /**
     * Default constructor.
     */
    public CreditClassMandatoryDocumentInitializer()
    {
        super(CLASS_REFERENCE);
    }

    @Override
    protected void createClass(BaseClass xclass)
    {
        xclass.addTextField(NAME, NAME, 255);
        xclass.addStaticListField(TYPE, TYPE, 1, false, String.join(ListClass.DEFAULT_SEPARATOR, TYPES),
            StaticListClass.DISPLAYTYPE_SELECT, ListClass.DEFAULT_SEPARATOR);
    }
}
