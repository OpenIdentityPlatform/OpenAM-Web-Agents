#
# The contents of this file are subject to the terms of the Common Development and
# Distribution License (the License). You may not use this file except in compliance with the
# License.
#
# You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
# specific language governing permission and limitations under the License.
#
# When distributing Covered Software, include this CDDL Header Notice in each file and include
# the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
# Header, with the fields enclosed by brackets [] replaced by your own identifying
# information: "Portions copyright [year] [name of copyright owner]".
#
# Copyright 2014 - 2016 ForgeRock AS.
# Portions Copyright 2026 3A Systems, LLC.
#

ifndef	SOLARIS_MK_INCLUDED
SOLARIS_MK_INCLUDED := true
	
ifneq ($(filter default undefined,$(origin CC)),)
 CC := suncc
endif

ifneq ($(filter gcc gcc-%,$(notdir $(lastword $(CC)))),)
 SHARED := -shared
 CFLAGS += -std=gnu99 -fPIC -pthread
 LDFLAGS += -pthread
 OPT_DEBUG := -O0
 OPT_RELEASE := -O2
else
 SHARED := -G
 CFLAGS += -xc99=all -mt
 ifeq ($(OS_MARCH), i86pc)
  CFLAGS += -KPIC
 else
  CFLAGS += -xcode=pic32 -xmemalign=8i
 endif
 OPT_DEBUG := -xO0
 OPT_RELEASE := -xO3
endif

CFLAGS += -g -D_REENTRANT -DSOLARIS -D_POSIX_PTHREAD_SEMANTICS
ifdef DEBUG
 CFLAGS += $(OPT_DEBUG) -DDEBUG
else
 CFLAGS += $(OPT_RELEASE) -DNDEBUG
endif

ifeq ($(OS_MARCH), i86pc)
 OS_ARCH_EXT := _X86
else
 OS_ARCH_EXT := _SPARC
endif

ifdef 64
 CFLAGS += -m64
 LDFLAGS += -m64
else
 CFLAGS += -m32 -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -D_LARGEFILE64_SOURCE
 LDFLAGS += -m32
endif

$(TEST_OBJECTS): CFLAGS += -D_UINTPTR_T_DEFINED

LDFLAGS += -Wl,-i,-z,ignore,-z,lazyload,-z,combreloc,-z,origin -Wl,-R,'$$ORIGIN/../lib',-R,'$$ORIGIN'
LDFLAGS_SO = -Wl,-z,nodefs
LDLIBS += -lc -lsocket -lnsl -ldl -lrt -lsendfile -lresolv -lsec -lm

libopenam: $(OUT_OBJS)
	@$(ECHO) "[*** Creating "$@" shared library ***]"
	${CC} $(SHARED) -Wl,-h,libopenam.so $(LDFLAGS) $(LDFLAGS_SO) $(OUT_OBJS) $(LDLIBS) -o build/libopenam.so
	
apache: $(OUT_OBJS) $(APACHE_OUT_OBJS)
	@$(ECHO) "[*** Creating "$@" shared library ***]"
	${CC} $(SHARED) -Wl,-h,mod_openam.so -Wl,-M,source/apache/agent.map $(LDFLAGS) $(LDFLAGS_SO) $(OUT_OBJS) \
	    $(APACHE_OUT_OBJS) $(LDLIBS) -o build/mod_openam.so

apache22: apache22_pre $(OUT_OBJS) $(APACHE22_OUT_OBJS) apache22_post
	@$(ECHO) "[*** Creating "$@" shared library ***]"
	${CC} $(SHARED) -Wl,-h,mod_openam.so -Wl,-M,source/apache/agent.map $(LDFLAGS) $(LDFLAGS_SO) $(OUT_OBJS) \
	    $(APACHE22_OUT_OBJS) $(LDLIBS) -o build/mod_openam.so
	
iis: 
	$(error IIS target is not supported on this platform)

varnish: 
	$(error Varnish target is not supported on this platform)

varnish3: 
	$(error Varnish target is not supported on this platform)
	
agentadmin: $(OUT_OBJS) $(ADMIN_OUT_OBJS)
	@$(ECHO) "[*** Creating "$@" binary ***]"
	${CC} $(LDFLAGS) $(OUT_OBJS) $(ADMIN_OUT_OBJS) $(LDLIBS) -o $(OBJDIR)/agentadmin

tests: CFLAGS += $(COMPILEFLAG)DUNIT_TEST
tests: clean build version test_includes $(OUT_OBJS) $(TEST_OBJECTS) 
	@$(ECHO) "[***** Building "$@" binary *****]"
	${CC} $(LDFLAGS) $(OUT_OBJS) $(TEST_OBJECTS) $(LDLIBS) -o $(OBJDIR)$(PS)test
	
endif
