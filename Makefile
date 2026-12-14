SHELL := /bin/sh
CARGO ?= cargo

.PHONY: help check test test-release eval lint fmt fmt-check clippy package clean

help:
	@printf '%s\n' \
	  '  make check        test + lint' \
	  '  make test         debug tests' \
	  '  make test-release optimized tests' \
	  '  make eval         end-to-end compression integrity evals' \
	  '  make lint         fmt check + clippy -D warnings' \
	  '  make fmt          format sources' \
	  '  make fmt-check    verify formatting' \
	  '  make clippy       clippy with warnings denied' \
	  '  make package      package list + verification' \
	  '  make clean        remove build artifacts'

check: test lint

test:
	$(CARGO) test
	$(CARGO) test --all-features

test-release:
	$(CARGO) test --all-features --release

eval:
	$(CARGO) run --release --example eval

lint: fmt-check clippy

fmt:
	$(CARGO) fmt

fmt-check:
	$(CARGO) fmt --check

clippy:
	$(CARGO) clippy --all-targets -- -D warnings
	$(CARGO) clippy --all-targets --all-features -- -D warnings

package:
	$(CARGO) package --list
	$(CARGO) package

clean:
	$(CARGO) clean
