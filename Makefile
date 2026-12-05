# Build the nsmBit native Suricata output plugin.
#
# The plugin is deliberately compiled against the exact Suricata source tree
# the runtime image is versioned with.  In the container build the source tree
# is configured and built by the Dockerfile before this Makefile runs, so
# `src/autoconf.h` and `rust/gen/rust-bindings.h` are available.
#
# Standalone use requires a configured+build Suricata 8.0.8 tree:
#   make SURICATA_SRC=/path/to/suricata-8.0.8
#
# Unresolved Suricata/Rust symbols are resolved at load time from the
# `-rdynamic` Suricata executable; the plugin links no Suricata library itself.

SURICATA_SRC ?= /src/suricata-8.0.8
OUT ?= build
CC ?= cc
IMAGE ?= engine-suricata
UPLOADER_IMAGE ?= engine-suricata-uploader
SURICATA_VERSION ?= 8.0.8
CFLAGS ?= -O2 -g -fPIC -Wall -Wextra -Wformat=2 -Wshadow -Wpointer-arith -Wstrict-prototypes
CPPFLAGS += \
	-I$(SURICATA_SRC)/src \
	-I$(SURICATA_SRC)/rust/gen \
	-DHAVE_CONFIG_H \
	-D__SCFILENAME__=\"nsmbit_alert_logger.c\"

PLUGIN := $(OUT)/nsmbit-alert.so
SOURCES := \
	src/plugin/nsmbit_alert_logger.c \
	src/plugin/sha256.c
HEADERS := \
	src/plugin/sha256.h

.PHONY: all clean image uploader-image

all: $(PLUGIN)

$(PLUGIN): $(SOURCES) $(HEADERS)
	mkdir -p $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -shared -pthread -o $@ $(SOURCES)

# CI convenience targets.  Images are built only in GitHub Actions, never by
# the agent's local workflow.
image:
	docker build --pull \
		-t $(IMAGE):$(SURICATA_VERSION) \
		-t $(IMAGE):latest \
		.

uploader-image:
	docker build --pull \
		-f Dockerfile.uploader \
		-t $(UPLOADER_IMAGE):$(SURICATA_VERSION) \
		-t $(UPLOADER_IMAGE):latest \
		.

clean:
	rm -f $(PLUGIN)
