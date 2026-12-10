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

# make options:
#  64=1 builds 64bit binary
#  DEBUG=1 builds debug binary version

64=1
# DEBUG=1

VERSION := 4.2.0-SNAPSHOT

ifneq ("$(PROGRAMFILES)$(ProgramFiles)","")
 OS_ARCH := WINNT
 RMALL := cmd /c del /F /Q
 RMDIR := cmd /c rmdir /S /Q
 SED := cmd /c sed.exe
 ECHO := cmd /c echo
 MKDIR := cmd /c mkdir
 CP := cmd /c copy /Y
 CD := cd
 EXEC := 
 REVISION := Revision: $(shell git rev-parse --short HEAD)
 BUILD_MACHINE := $(shell hostname)
 IDENT_DATE := $(shell powershell get-date -format "{dd.MM.yyyy}")
 PATHSEP=\\
 SUB=/
 COMPILEFLAG=/
 COMPILEOPTS=/Fd$@.pdb /Fo$(dir $@)
 OBJ=obj
else
 OS_ARCH := $(shell uname -s)
 OS_MARCH := $(shell uname -m)
 RMALL := rm -fr
 RMDIR := $(RMALL)
 SED := sed
 ECHO := echo
 MKDIR := mkdir -p
 CP := cp
 CD := cd
 EXEC := ./
 REVISION := Revision: $(shell git rev-parse --short HEAD)
 BUILD_MACHINE := $(shell hostname)
 IDENT_DATE := $(shell date +'%d.%m.%y')
 PATHSEP=/
 SUB=%
 COMPILEFLAG=-
 COMPILEOPTS=-c -o $@
 OBJ=o
endif

SED_ROPT := r
OS_ARCH_EXT := 
	
ifdef 64
 OS_BITS := _64bit
else
 OS_BITS :=
endif

PS=$(strip $(PATHSEP))

CFLAGS := $(COMPILEFLAG)I.$(PS)source $(COMPILEFLAG)I.$(PS)zlib $(COMPILEFLAG)I.$(PS)expat $(COMPILEFLAG)I.$(PS)pcre2 \
	  $(COMPILEFLAG)I.$(PS)llhttp \
	  $(COMPILEFLAG)DPCRE2_CODE_UNIT_WIDTH=8 $(COMPILEFLAG)DPCRE2_STATIC $(COMPILEFLAG)DAM_BINARY_LICENSE
OBJDIR := build

APACHE_SOURCES := source/apache/agent.c
APACHE22_SOURCES := source/apache/agent22.c
IIS_SOURCES := source/iis/agent.c
VARNISH_SOURCES := source/varnish/agent.c source/varnish/vcc_if.c
VARNISH_ASM_SOURCES := source/varnish/remap_64.s
VARNISH3_SOURCES := source/varnish3/agent.c source/varnish3/vcc_if.c
VARNISH3_ASM_SOURCES := source/varnish3/remap_64.s
ADMIN_SOURCES := source/admin.c source/admin_iis.c
PCRE2_SOURCES := $(wildcard pcre2/*.c)
# xmltok_impl.c and xmltok_ns.c are included by xmltok.c.
EXPAT_SOURCES := expat/xmlparse.c expat/xmlrole.c expat/xmltok.c expat/xcs.c
ifeq ($(OS_ARCH), WINNT)
 EXPAT_SOURCES += expat/random_rand_s.c
else ifeq ($(OS_ARCH), Darwin)
 EXPAT_SOURCES += expat/random_arc4random_buf.c
else
 EXPAT_SOURCES += expat/random_dev_urandom.c
endif
SOURCES := $(filter-out $(ADMIN_SOURCES), $(wildcard source/*.c)) $(EXPAT_SOURCES) $(PCRE2_SOURCES) $(wildcard zlib/*.c) \
	  $(wildcard llhttp/*.c)
OBJECTS := $(SOURCES:.c=.$(OBJ))
PCRE2_OBJECTS := $(PCRE2_SOURCES:.c=.$(OBJ))
OUT_OBJS := $(addprefix $(OBJDIR)/,$(OBJECTS))
ADMIN_OBJECTS := $(ADMIN_SOURCES:.c=.$(OBJ))
ADMIN_OUT_OBJS := $(addprefix $(OBJDIR)/,$(ADMIN_OBJECTS))
APACHE_OBJECTS := $(APACHE_SOURCES:.c=.$(OBJ))
APACHE22_OBJECTS := $(APACHE22_SOURCES:.c=.$(OBJ))
APACHE_OUT_OBJS := $(addprefix $(OBJDIR)/,$(APACHE_OBJECTS))
APACHE22_OUT_OBJS := $(addprefix $(OBJDIR)/,$(APACHE22_OBJECTS))
IIS_OBJECTS := $(IIS_SOURCES:.c=.$(OBJ))
IIS_OUT_OBJS := $(addprefix $(OBJDIR)/,$(IIS_OBJECTS))
VARNISH_OBJECTS := $(VARNISH_SOURCES:.c=.$(OBJ))
VARNISH_OUT_OBJS := $(addprefix $(OBJDIR)/,$(VARNISH_OBJECTS))
VARNISH_ASM_OBJS := $(addprefix $(OBJDIR)/,$(VARNISH_ASM_SOURCES:.s=.$(OBJ)))
VARNISH3_OBJECTS := $(VARNISH3_SOURCES:.c=.$(OBJ))
VARNISH3_ASM_OBJS := $(addprefix $(OBJDIR)/,$(VARNISH3_ASM_SOURCES:.s=.$(OBJ)))
VARNISH3_OUT_OBJS := $(addprefix $(OBJDIR)/,$(VARNISH3_OBJECTS))
ifdef TESTS
 TEST_FILES := $(addprefix tests/,$(addsuffix .c,$(TESTS)))
else
 TEST_FILES := $(filter-out test_MAIN.c, $(wildcard tests/*.c))
endif
TEST_SOURCES := $(wildcard cmocka/*.c) $(wildcard tests/*.c)
TEST_OBJECTS := $(addprefix $(OBJDIR)/,$(TEST_SOURCES:.c=.$(OBJ)))

$(addprefix $(OBJDIR)/,$(PCRE2_OBJECTS)): CFLAGS += $(COMPILEFLAG)DHAVE_CONFIG_H

$(APACHE_OUT_OBJS): CFLAGS += $(APACHE_CPPFLAGS) $(COMPILEFLAG)Iextlib/$(OS_ARCH)_$(OS_MARCH)/apache24/include \
	$(COMPILEFLAG)Iextlib/$(OS_ARCH)$(OS_MARCH)/apache24/include \
	$(COMPILEFLAG)Iextlib/$(OS_ARCH)/apache24/include $(COMPILEFLAG)DAPACHE2 $(COMPILEFLAG)DAPACHE24
$(VARNISH_OUT_OBJS): CFLAGS += $(VARNISH_CPPFLAGS) $(COMPILEFLAG)Iextlib/$(OS_ARCH)/varnish/include
$(VARNISH3_OUT_OBJS): CFLAGS += $(VARNISH_CPPFLAGS) $(COMPILEFLAG)Iextlib/$(OS_ARCH)/varnish3/include
$(APACHE22_OUT_OBJS): CFLAGS += $(APACHE_CPPFLAGS) $(COMPILEFLAG)Iextlib/$(OS_ARCH)_$(OS_MARCH)/apache22/include \
	$(COMPILEFLAG)Iextlib/$(OS_ARCH)$(OS_MARCH)/apache22/include \
	$(COMPILEFLAG)Iextlib/$(OS_ARCH)/apache22$(VENDOR_EXT)/include $(COMPILEFLAG)DAPACHE2
$(TEST_OBJECTS): CFLAGS += $(COMPILEFLAG)I.$(PS)cmocka $(COMPILEFLAG)I.$(PS)tests $(COMPILEFLAG)I.$(PS)$(OBJDIR)$(PS)tests \
	$(COMPILEFLAG)DHAVE_SIGNAL_H $(COMPILEFLAG)DUNIT_TEST

ifeq ($(OS_ARCH), Linux)
 include Makefile.linux.mk
endif
ifeq ($(OS_ARCH), SunOS)
 include Makefile.solaris.mk
endif
ifeq ($(OS_ARCH), AIX)
 include Makefile.aix.mk
endif
ifeq ($(OS_ARCH), Darwin)
 include Makefile.macos.mk
 SED_ROPT := E
endif
ifeq ($(OS_ARCH), WINNT)
 include Makefile.windows.mk
endif

ifeq ($(OS_ARCH_EXT),_arm64)
 ZIP_PLATFORM := $(OS_ARCH)_arm64
else
 ZIP_PLATFORM := $(OS_ARCH)$(OS_ARCH_EXT)$(OS_BITS)
endif

# ZIP recipes clean the shared build tree before compiling and packaging.
ifneq ($(filter all %zip tests nginxcore-build,$(or $(MAKECMDGOALS),all)),)
 .NOTPARALLEL:
endif

ifneq ($(filter Linux Darwin SunOS,$(OS_ARCH)),)
 APACHE_DEP_ROOT ?= $(CURDIR)/.deps/$(OS_ARCH)-$(OS_MARCH)$(OS_BITS)
 apache_dep_dir := $(APACHE_DEP_ROOT)
 # Only the Linux Apache builder installs an Apache toolchain fingerprint.
 ifneq ($(if $(WEBAGENT_GLIBC_ROOT),$(wildcard $(WEBAGENT_GLIBC_ROOT)/toolchain-id)),)
  apache_dep_dir := $(shell ./prepare-apache.sh --cache-root "$(APACHE_DEP_ROOT)")
  ifeq ($(apache_dep_dir),)
   $(error Cannot resolve the Apache dependency directory)
  endif
 endif
 ifeq ($(strip $(APACHE_CPPFLAGS)),)
  # Preserve externally supplied SDKs and the IBM HTTP Server include path.
  ifeq ($(wildcard extlib/$(OS_ARCH)_$(OS_MARCH)/apache24/include/httpd.h extlib/$(OS_ARCH)$(OS_MARCH)/apache24/include/httpd.h extlib/$(OS_ARCH)/apache24/include/httpd.h),)
   $(APACHE_OUT_OBJS): CFLAGS += -I$(apache_dep_dir)/apache24/include -I$(apache_dep_dir)/apache24/include/apr-1
   $(APACHE_OUT_OBJS): | $(apache_dep_dir)/apache24/.ready
  endif
  ifeq ($(filter ibmhttp7zip,$(MAKECMDGOALS)),)
   ifeq ($(wildcard extlib/$(OS_ARCH)_$(OS_MARCH)/apache22/include/httpd.h extlib/$(OS_ARCH)$(OS_MARCH)/apache22/include/httpd.h extlib/$(OS_ARCH)/apache22/include/httpd.h),)
    $(APACHE22_OUT_OBJS): CFLAGS += -I$(apache_dep_dir)/apache22/include -I$(apache_dep_dir)/apache22/include/apr-1
    $(APACHE22_OUT_OBJS): | $(apache_dep_dir)/apache22/.ready
   endif
  endif
 endif
 $(apache_dep_dir)/%/.ready: prepare-apache.sh ci/apache-sources.txt
	./prepare-apache.sh $* "$(@D)" "$(if $(strip $(64)),64,32)"
endif

VERSION_NUM := $(shell $(ECHO) $(VERSION) | $(SED) "s/[^-\.0-9]*//g" | $(SED) "s/[\.-]/,/g" | $(SED) "/.*,$$/ s/$$/0/")

$(OBJDIR)/%.$(OBJ): %.c
	@$(ECHO) "[*** Compiling "$<" ***]"
	$(CC) $(CFLAGS) $< $(COMPILEOPTS)

$(OBJDIR)/%.$(OBJ): %.s
	@$(ECHO) "[*** Compiling "$<" ***]"
	$(CC) $(CFLAGS) $< $(COMPILEOPTS)
	
.DEFAULT_GOAL := all

all: apachezip

.PHONY: build
build:
	$(MKDIR) $(OBJDIR)$(PS)expat
	$(MKDIR) $(OBJDIR)$(PS)pcre2
	$(MKDIR) $(OBJDIR)$(PS)llhttp
	$(MKDIR) $(OBJDIR)$(PS)zlib
	$(MKDIR) $(OBJDIR)$(PS)cmocka
	$(MKDIR) $(OBJDIR)$(PS)tests
	$(MKDIR) $(OBJDIR)$(PS)dist
	$(MKDIR) $(OBJDIR)$(PS)64
	$(MKDIR) $(OBJDIR)$(PS)64$(PS)expat
	$(MKDIR) $(OBJDIR)$(PS)64$(PS)pcre2
	$(MKDIR) $(OBJDIR)$(PS)64$(PS)llhttp
	$(MKDIR) $(OBJDIR)$(PS)64$(PS)zlib
	$(MKDIR) $(OBJDIR)$(PS)64$(PS)source
	$(MKDIR) $(OBJDIR)$(PS)source$(PS)apache
	$(MKDIR) $(OBJDIR)$(PS)source$(PS)iis
	$(MKDIR) $(OBJDIR)$(PS)64$(PS)source$(PS)iis
	$(MKDIR) $(OBJDIR)$(PS)source$(PS)varnish
	$(MKDIR) $(OBJDIR)$(PS)source$(PS)varnish3

# CodeQL traces only the subsequent agent build. The legacy HTTP parser is
# vendored under source/ until it is replaced by the separate llhttp directory.
.PHONY: codeql-dependencies
codeql-dependencies: $(filter-out $(OBJDIR)/source/%,$(OUT_OBJS)) \
	  $(filter $(OBJDIR)/source/http_parser.$(OBJ),$(OUT_OBJS))

ifneq ($(filter Linux Darwin SunOS,$(OS_ARCH)),)
PYTHON ?= python3
.PHONY: check
check:
	$(MAKE) OBJDIR=$(OBJDIR)/unit tests
	cd "$(or $(UNIT_TEST_DIR),$(OBJDIR)/unit)" && $(PYTHON) "$(CURDIR)/tests/openam_fixture.py" \
	    $(UNIT_TEST_ENV) "$(abspath $(OBJDIR)/unit/test)" </dev/null
endif

version:
	@$(ECHO) "[***** Updating version.h *****]"
	-$(RMALL) source$(PS)version.h
	$(SED) -e "s$(SUB)_REVISION_$(SUB)$(REVISION)$(SUB)g" \
	    -e "s$(SUB)_IDENT_DATE_$(SUB)$(IDENT_DATE)$(SUB)g" \
	    -e "s$(SUB)_BUILD_MACHINE_$(SUB)$(BUILD_MACHINE)$(SUB)g" \
	    -e "s$(SUB)_VERSION_NUM_$(SUB)$(VERSION_NUM)$(SUB)g" \
	    -e "s$(SUB)_CONTAINER_$(SUB)$(CONTAINER)$(SUB)g" \
	    -e "s$(SUB)_VERSION_$(SUB)$(VERSION)$(SUB)g" < source$(PS)version.template > source$(PS)version.h

clean:
	-$(RMDIR) $(OBJDIR)
	-$(RMALL) source$(PS)version.h

test_includes:
	@$(ECHO) "[***** Creating tests.h *****]"
	-$(MKDIR) $(OBJDIR)$(PS)tests
	-$(RMALL) $(OBJDIR)$(PS)tests$(PS)tests.h
	$(SED) -$(SED_ROPT) "/.*static.+/d" $(TEST_FILES) | $(SED) -$(SED_ROPT)n "/.*\(void[ \t]*\*\*[ \t]*state\)/p" | sed -$(SED_ROPT) "s/\{/\;/g" > $(OBJDIR)$(PS)tests$(PS)tests.h.template
	$(CP) $(OBJDIR)$(PS)tests$(PS)tests.h.template $(OBJDIR)$(PS)tests$(PS)tests.h
	$(ECHO) "const struct CMUnitTest tests[] = {" >> $(OBJDIR)$(PS)tests$(PS)tests.h
	$(SED) -$(SED_ROPT)n "s/void (test_.*[^\(])\(.*/cmocka_unit_test(\1),/p" $(OBJDIR)$(PS)tests$(PS)tests.h.template >> $(OBJDIR)$(PS)tests$(PS)tests.h
	$(ECHO) "};" >> $(OBJDIR)$(PS)tests$(PS)tests.h
	$(SED) -ie "s$(SUB)\"$(SUB) $(SUB)g" $(OBJDIR)$(PS)tests$(PS)tests.h

ifneq ($(filter Linux Darwin SunOS,$(OS_ARCH)),)
NGINX_CORE_DIR ?= $(CURDIR)/build/nginx-core
NGINX_MODULE ?= $(CURDIR)/build/nginx/objs/ngx_http_openam_module.so
NGINX_PACKAGE := $(OBJDIR)/nginx-package
NGINX_AGENT := $(NGINX_PACKAGE)/web_agents/nginx_agent
NGINX_ZIP = NGINX_$(NGINX_VERSION)_$(ZIP_PLATFORM)_$(VERSION).zip

.PHONY: nginxcore nginxcore-build nginxzip
nginxcore:
	$(MAKE) OBJDIR="$(NGINX_CORE_DIR)" nginxcore-build

nginxcore-build: CFLAGS += -DAM_LOG_QUEUE_SIZE=1024
nginxcore-build: CONTAINER = $(strip nginx $(NGINX_VERSION) $(OS_ARCH)$(OS_ARCH_EXT) $(subst _,,$(OS_BITS)))
nginxcore-build: clean build version agentadmin
	$(AR) rcs "$(OBJDIR)/libopenam-nginx.a" $(OUT_OBJS)

# Assemble the module built against the upstream nginx source tree.
nginxzip:
	test -n "$(NGINX_VERSION)"
	$(RMDIR) "$(NGINX_PACKAGE)"
	$(MKDIR) "$(NGINX_AGENT)/bin" "$(NGINX_AGENT)/lib" "$(NGINX_AGENT)/legal" \
	    "$(NGINX_AGENT)/instances" "$(NGINX_AGENT)/log" "$(NGINX_AGENT)/config"
	$(CP) "$(NGINX_CORE_DIR)/agentadmin" "$(NGINX_AGENT)/bin/"
	$(CP) "$(NGINX_MODULE)" "$(NGINX_AGENT)/lib/openam_ngx_auth_module.so"
	$(CP) config/agent.conf.template "$(NGINX_AGENT)/config/"
	$(CP) legal/* "$(NGINX_AGENT)/legal/"
	cd "$(NGINX_PACKAGE)" && ./web_agents/nginx_agent/bin/agentadmin --a "$(NGINX_ZIP)" web_agents
	mv "$(NGINX_PACKAGE)/$(NGINX_ZIP)" "$(OBJDIR)/"
endif

ifneq ($(OS_ARCH),WINNT)
apachezip: CFLAGS += $(COMPILEFLAG)DSERVER_VERSION='"2.4.x"'
apachezip: CONTAINER = $(strip Apache 2.4 $(OS_ARCH)$(OS_ARCH_EXT) $(subst _,,$(OS_BITS)))
apachezip: clean build version apache agentadmin
	@$(ECHO) "[***** Building Apache 2.4 agent archive *****]"
	$(MKDIR) $(OBJDIR)$(PS)web_agents
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache24_agent
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)bin
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)lib
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)legal
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)instances
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)log
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)config
	$(CP) $(OBJDIR)$(PS)agentadmin* $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)bin$(PS)
	$(CP) $(OBJDIR)$(PS)mod_openam.so $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)lib$(PS)
	$(CP) config$(PS)* $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)config$(PS)
	$(CP) legal$(PS)* $(OBJDIR)$(PS)web_agents$(PS)apache24_agent$(PS)legal$(PS)
	$(CD) $(OBJDIR) && $(EXEC)agentadmin --a Apache_v24_$(ZIP_PLATFORM)_$(VERSION).zip web_agents
endif

apache22_pre:
	-$(CP) source$(PS)apache$(PS)agent.c source$(PS)apache$(PS)agent22.c

apache22_post:
	-$(RMALL) source$(PS)apache$(PS)agent22.c

ifneq ($(OS_ARCH),WINNT)
apache22zip: CFLAGS += $(COMPILEFLAG)DSERVER_VERSION='"2.2.x"'
apache22zip: CONTAINER = $(strip Apache 2.2 $(OS_ARCH)$(OS_ARCH_EXT) $(subst _,,$(OS_BITS)))
apache22zip: clean build version apache22 agentadmin
	@$(ECHO) "[***** Building Apache 2.2 agent archive *****]"
	$(MKDIR) $(OBJDIR)$(PS)web_agents
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache22_agent
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)bin
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)lib
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)legal
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)instances
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)log
	$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)config
	$(CP) $(OBJDIR)$(PS)agentadmin* $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)bin$(PS)
	$(CP) $(OBJDIR)$(PS)mod_openam.so $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)lib$(PS)
	$(CP) config$(PS)* $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)config$(PS)
	$(CP) legal$(PS)* $(OBJDIR)$(PS)web_agents$(PS)apache22_agent$(PS)legal$(PS)
	$(CD) $(OBJDIR) && $(EXEC)agentadmin --a Apache_v22_$(ZIP_PLATFORM)_$(VERSION).zip web_agents
endif

ibmhttp7zip: CFLAGS += $(COMPILEFLAG)DSERVER_VERSION='"2.2.x (IBM HTTP Server 7)"'
ibmhttp7zip: VENDOR_EXT = _ibmhttp
ibmhttp7zip: CONTAINER = $(strip IBM HTTP Server 7 $(OS_ARCH)$(OS_ARCH_EXT) $(subst _,,$(OS_BITS)))
ibmhttp7zip: clean build version apache22 agentadmin
	@$(ECHO) "[***** Building IBM HTTP Server 7 agent archive *****]"
	-$(MKDIR) $(OBJDIR)$(PS)web_agents
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)bin
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)lib
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)legal
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)instances
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)log
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)config
	-$(CP) $(OBJDIR)$(PS)agentadmin* $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)bin$(PS)
	-$(CP) $(OBJDIR)$(PS)mod_openam.so $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)lib$(PS)
	-$(CP) $(OBJDIR)$(PS)mod_openam.dll $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)lib$(PS)
	-$(CP) $(OBJDIR)$(PS)mod_openam.pdb $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)lib$(PS)
	-$(CP) config$(PS)* $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)config$(PS)
	-$(CP) legal$(PS)* $(OBJDIR)$(PS)web_agents$(PS)httpserver7_agent$(PS)legal$(PS)
	$(CD) $(OBJDIR) && $(EXEC)agentadmin --a IBMHTTP_v7_$(ZIP_PLATFORM)_$(VERSION).zip web_agents

ifneq ($(OS_ARCH),WINNT)
iiszip: CFLAGS += $(COMPILEFLAG)DSERVER_VERSION='"7.5, 8.x"'
iiszip: CONTAINER = $(strip IIS 7.5, 8.x $(OS_ARCH)$(OS_ARCH_EXT) 32\/64bit)
iiszip: clean build version iis
	@$(ECHO) "[***** Building IIS agent archive *****]"
	-$(MKDIR) $(OBJDIR)$(PS)web_agents
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)iis_agent
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)bin
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)lib
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)legal
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)instances
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)log
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)config
	-$(CP) $(OBJDIR)$(PS)dist$(PS)agentadmin* $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)bin$(PS)
	-$(CP) $(OBJDIR)$(PS)dist$(PS)mod_iis_openam* $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)lib$(PS)
	-$(CP) config$(PS)* $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)config$(PS)
	-$(CP) legal$(PS)* $(OBJDIR)$(PS)web_agents$(PS)iis_agent$(PS)legal$(PS)
	$(CD) $(OBJDIR) && $(EXEC)agentadmin --a IIS_$(OS_ARCH)_$(VERSION).zip web_agents
endif

varnishzip: CFLAGS += $(COMPILEFLAG)DSERVER_VERSION='"4.1.x"'
varnishzip: CONTAINER = $(strip Varnish 4.1.x $(OS_ARCH)$(OS_ARCH_EXT) $(subst _,,$(OS_BITS)))
varnishzip: clean build version varnish agentadmin
	@$(ECHO) "[***** Building Varnish agent archive *****]"
	-$(MKDIR) $(OBJDIR)$(PS)web_agents
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish_agent
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)bin
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)lib
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)legal
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)instances
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)log
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)config
	-$(CP) $(OBJDIR)$(PS)agentadmin* $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)bin$(PS)
	-$(CP) $(OBJDIR)$(PS)libvmod_am.so $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)lib$(PS)
	-$(CP) config$(PS)* $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)config$(PS)
	-$(CP) legal$(PS)* $(OBJDIR)$(PS)web_agents$(PS)varnish_agent$(PS)legal$(PS)
	$(CD) $(OBJDIR) && $(EXEC)agentadmin --a Varnish_v4_$(ZIP_PLATFORM)_$(VERSION).zip web_agents

varnish3zip: CFLAGS += $(COMPILEFLAG)DSERVER_VERSION='"3.0.x"'
varnish3zip: CONTAINER = $(strip Varnish 3.0.x $(OS_ARCH)$(OS_ARCH_EXT) $(subst _,,$(OS_BITS)))
varnish3zip: clean build version varnish3 agentadmin
	@$(ECHO) "[***** Building Varnish agent archive *****]"
	-$(MKDIR) $(OBJDIR)$(PS)web_agents
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)bin
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)lib
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)legal
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)instances
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)log
	-$(MKDIR) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)config
	-$(CP) $(OBJDIR)$(PS)agentadmin* $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)bin$(PS)
	-$(CP) $(OBJDIR)$(PS)libvmod_am.so $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)lib$(PS)
	-$(CP) config$(PS)* $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)config$(PS)
	-$(CP) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)config$(PS)agent.vcl3.template $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)config$(PS)agent.vcl.template
	-$(RMALL) $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)config$(PS)agent.vcl3.template
	-$(CP) legal$(PS)* $(OBJDIR)$(PS)web_agents$(PS)varnish3_agent$(PS)legal$(PS)
	$(CD) $(OBJDIR) && $(EXEC)agentadmin --a Varnish_v3_$(ZIP_PLATFORM)_$(VERSION).zip web_agents
	
