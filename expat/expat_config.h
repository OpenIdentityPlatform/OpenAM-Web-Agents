/**
 * The contents of this file are subject to the terms of the Common Development and
 * Distribution License (the License). You may not use this file except in compliance with the
 * License.
 *
 * You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
 * specific language governing permission and limitations under the License.
 *
 * When distributing Covered Software, include this CDDL Header Notice in each file and include
 * the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
 * Header, with the fields enclosed by brackets [] replaced by your own identifying
 * information: "Portions copyright [year] [name of copyright owner]".
 *
 * Copyright 2014 - 2015 ForgeRock AS.
 * Portions Copyright 2026 3A Systems, LLC.
 */

#ifndef EXPAT_CONFIG_H
#define EXPAT_CONFIG_H

#if defined(_AIX) || (defined(__sun) && (defined(__sparc) || defined(__sparcv9))) \
        || (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define BYTEORDER 4321
#else
#define BYTEORDER 1234
#endif

#define XML_CONTEXT_BYTES 1024
#define XML_DTD 1
#define XML_GE 1
#define XML_NS 1

#if defined(__APPLE__)
#define HAVE_ARC4RANDOM_BUF 1
#elif !defined(_WIN32)
/* Keep the entropy source compatible with older Linux and Unix runtimes. */
#define XML_DEV_URANDOM 1
#endif

#endif /* EXPAT_CONFIG_H */
