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

import org.xwiki.component.annotation.Component;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.LocalDocumentReference;

import com.xpn.xwiki.doc.AbstractMandatoryClassInitializer;
import com.xpn.xwiki.objects.classes.BaseClass;

import jakarta.inject.Named;
import jakarta.inject.Singleton;

/**
 * Mandatory class initializer for the class holding, in an advisory document, a CWE (Common Weakness Enumeration
 * entry) the vulnerability belongs to.
 *
 * @version $Id$
 * @since 2.4.0
 */
@Component
@Singleton
@Named("CWEClassMandatoryDocumentInitializer")
public class CWEClassMandatoryDocumentInitializer extends AbstractMandatoryClassInitializer
{
    /**
     * The CWE identifier, e.g. {@code CWE-94}.
     */
    public static final String CWE_ID = "cweId";

    /**
     * The name of the CWE.
     */
    public static final String NAME = "name";

    /**
     * Reference of the xclass.
     */
    public static final EntityReference CLASS_REFERENCE =
        new LocalDocumentReference(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CODE_SPACE_LIST,
            "SecurityAdvisoryCWEClass");

    /**
     * Default constructor.
     */
    public CWEClassMandatoryDocumentInitializer()
    {
        super(CLASS_REFERENCE);
    }

    @Override
    protected void createClass(BaseClass xclass)
    {
        xclass.addTextField(CWE_ID, CWE_ID, 30);
        xclass.addTextField(NAME, NAME, 255);
    }
}
