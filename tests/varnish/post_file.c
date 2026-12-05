/*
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
 * Copyright 2026 3A Systems, LLC.
 */

#include "varnish_post_file.h"

#include <assert.h>
#include <string.h>

int main(int argc, char **argv) {
    const char body[] = "synthetic POST body";
    char saved[sizeof(body) - 1];
    FILE *stream;

    assert(argc == 2);
    stream = open_post_preservation_file(argv[1]);
    assert(stream != NULL);
    assert(fputs(body, stream) >= 0);
    assert(fclose(stream) == 0);

    errno = 0;
    assert(open_post_preservation_file(argv[1]) == NULL);
    assert(errno == EEXIST);

    stream = fopen(argv[1], "rb");
    assert(stream != NULL);
    assert(fread(saved, 1, sizeof(saved), stream) == sizeof(saved));
    assert(memcmp(body, saved, sizeof(saved)) == 0);
    assert(fgetc(stream) == EOF);
    assert(fclose(stream) == 0);
    puts("Varnish POST file exclusive creation passed");
    return 0;
}
