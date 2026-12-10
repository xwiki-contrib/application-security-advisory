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

import java.util.Locale;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.xwiki.component.annotation.Component;
import org.xwiki.contrib.securityadvisory.AdvisoryReference;
import org.xwiki.model.reference.EntityReference;
import org.xwiki.model.reference.LocalDocumentReference;

import com.xpn.xwiki.doc.AbstractMandatoryClassInitializer;
import com.xpn.xwiki.objects.classes.BaseClass;
import com.xpn.xwiki.objects.classes.ListClass;
import com.xpn.xwiki.objects.classes.StaticListClass;

import jakarta.inject.Named;
import jakarta.inject.Singleton;

/**
 * Mandatory class initializer for the class holding, in an advisory document, a link describing the vulnerability in
 * the CVE record: a patch, an issue or a custom link.
 *
 * @version $Id$
 * @since 2.3.4
 */
@Component
@Singleton
@Named("ReferenceClassMandatoryDocumentInitializer")
public class ReferenceClassMandatoryDocumentInitializer extends AbstractMandatoryClassInitializer
{
    /**
     * What the link points to, one of the {@link AdvisoryReference.Kind} values, lower case.
     */
    public static final String KIND = "kind";

    /**
     * The URL of the link.
     */
    public static final String URL = "url";

    /**
     * The optional name of a custom link.
     */
    public static final String NAME = "name";

    /**
     * Reference of the xclass.
     */
    public static final EntityReference CLASS_REFERENCE =
        new LocalDocumentReference(SecurityAdvisoryApplicationClassMandatoryDocumentInitializer.CODE_SPACE_LIST,
            "SecurityAdvisoryReferenceClass");

    /**
     * Default constructor.
     */
    public ReferenceClassMandatoryDocumentInitializer()
    {
        super(CLASS_REFERENCE);
    }

    @Override
    protected void createClass(BaseClass xclass)
    {
        xclass.addStaticListField(KIND, KIND, 1, false,
            Stream.of(AdvisoryReference.Kind.values())
                .map(kind -> kind.name().toLowerCase(Locale.ROOT))
                .collect(Collectors.joining(ListClass.DEFAULT_SEPARATOR)),
            StaticListClass.DISPLAYTYPE_SELECT, ListClass.DEFAULT_SEPARATOR);
        xclass.addTextField(URL, URL, 255);
        xclass.addTextField(NAME, NAME, 255);
    }
}
