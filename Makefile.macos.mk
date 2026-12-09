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

ifndef	MACOS_MK_INCLUDED
MACOS_MK_INCLUDED := true
	
CC := clang
SHARED := -dynamiclib

CFLAGS  += -std=c99 -fPIC -fno-common -D_REENTRANT -arch $(OS_MARCH) -Wno-unused-value \
	    -Wno-deprecated-declarations

ifdef DEBUG
 CFLAGS += -g3 -fno-inline -O0 -DDEBUG -Wall
else
 CFLAGS += -g -O3 -DNDEBUG
endif

ifndef 64
 $(error 32bit build on this platform is not supported)
endif

LDFLAGS += -arch $(OS_MARCH) -lpthread -ldl

# Embed the stable Homebrew opt paths so installed modules can find the runtime.
ifeq ($(origin OPENSSL_LIB_DIR),undefined)
HOMEBREW_OPT := $(shell brew --prefix)/opt
OPENSSL_LIB_DIR := $(HOMEBREW_OPT)/openssl@3/lib
CFLAGS += -DAM_OPENSSL4_LIB_DIR='"$(HOMEBREW_OPT)/openssl@4/lib"'
endif
CFLAGS += -DAM_OPENSSL_LIB_DIR='"$(OPENSSL_LIB_DIR)"'

ifeq ($(OS_MARCH),arm64)
 OS_ARCH_EXT := _arm64
endif

libopenam: $(OUT_OBJS)
	@$(ECHO) "[*** Creating "$@" shared library ***]"
	${CC} $(SHARED) -Wl,-install_name,libopenam.dylib  $(LDFLAGS) $(OUT_OBJS) -o build/libopenam.dylib
	
apache: $(OUT_OBJS) $(APACHE_OUT_OBJS)
	@$(ECHO) "[*** Creating "$@" shared library ***]"
	${CC} -bundle -Wl,-undefined,dynamic_lookup -Wl,-exported_symbols_list,source/apache/agent.exp \
	    $(LDFLAGS) $(OUT_OBJS) $(APACHE_OUT_OBJS) -o build/mod_openam.so

apache22: apache22_pre $(OUT_OBJS) $(APACHE22_OUT_OBJS) apache22_post
	@$(ECHO) "[*** Creating "$@" shared library ***]"
	${CC} -bundle -Wl,-undefined,dynamic_lookup -Wl,-exported_symbols_list,source/apache/agent.exp \
	    $(LDFLAGS) $(OUT_OBJS) $(APACHE22_OUT_OBJS) -o build/mod_openam.so
	
iis: 
	$(error IIS target is not supported on this platform)

varnish: 
	$(error Varnish target is not supported on this platform)

varnish3: 
	$(error Varnish target is not supported on this platform)
	
agentadmin: $(OUT_OBJS) $(ADMIN_OUT_OBJS)
	@$(ECHO) "[*** Creating "$@" binary ***]"
	${CC} $(LDFLAGS) $(OUT_OBJS) $(ADMIN_OUT_OBJS) -o $(OBJDIR)/agentadmin

tests: CFLAGS += $(COMPILEFLAG)DUNIT_TEST
tests: clean build version test_includes $(OUT_OBJS) $(TEST_OBJECTS) 
	@$(ECHO) "[***** Building "$@" binary *****]"
	${CC} $(LDFLAGS) $(OUT_OBJS) $(TEST_OBJECTS) -o $(OBJDIR)$(PS)test

endif
