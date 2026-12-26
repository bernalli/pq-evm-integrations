OPENSSL ?= $(shell command -v /opt/homebrew/opt/openssl@3/bin/openssl || command -v openssl)
PYTHON  ?= python3

.PHONY: acvp-crosscheck test

acvp-crosscheck:
	PYTHONDONTWRITEBYTECODE=1 OPENSSL="$(OPENSSL)" $(PYTHON) acvp_crosscheck.py --vectors vectors/acvp_slh_128s_pure.json
	PYTHONDONTWRITEBYTECODE=1 OPENSSL="$(OPENSSL)" $(PYTHON) -m unittest -v test_kit_b.py

test: acvp-crosscheck
