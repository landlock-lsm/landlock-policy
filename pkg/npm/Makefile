# SPDX-License-Identifier: Apache-2.0 OR MIT

MANIFEST := package.json.in
SCHEMA := ../../schema/landlock-policy.json
PACKAGE_FILES := README.md ../../COPYRIGHT ../../LICENSE-APACHE ../../LICENSE-MIT
# Keep recursive cleanup confined to the package-local staging directory.
override TMP_DIR := tmp
PACKAGE_DIR := $(TMP_DIR)/package

.PHONY: build clean

# Cleaning generated files does not require Node.js or a valid manifest.
ifneq ($(MAKECMDGOALS),clean)
TARBALL := $(or $(shell node -p \
	'const p = JSON.parse(require("node:fs").readFileSync("$(MANIFEST)", "utf8")); \
	p.name + "-" + p.version + ".tgz"'), \
	$(error Could not determine the npm tarball name from $(MANIFEST)))

build: $(TARBALL)

# Keep the previous archive until a new one has been packed successfully.
landlock-policy-%.tgz: $(MANIFEST) $(SCHEMA) $(PACKAGE_FILES)
	test "$@" = "$(TARBALL)"
	test ! -d "$@"
	$(RM) -r -- "$(TMP_DIR)"
	mkdir -p "$(PACKAGE_DIR)/schema"
	install -m 0644 "$(MANIFEST)" "$(PACKAGE_DIR)/package.json"
	install -m 0644 $(PACKAGE_FILES) "$(PACKAGE_DIR)/"
	install -m 0644 "$(SCHEMA)" "$(PACKAGE_DIR)/schema/"
	npm pack --ignore-scripts --dry-run=false --pack-destination "$(TMP_DIR)" -- "./$(PACKAGE_DIR)"
	mv -f -- "$(TMP_DIR)/$@" "$@"
	$(RM) -r -- "$(TMP_DIR)"
endif

clean:
	$(RM) -r -- "$(TMP_DIR)"
	$(RM) -- landlock-policy-*.tgz
