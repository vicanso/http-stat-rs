lint:
	typos
	cargo clippy --all-targets --all -- --deny=warnings

dev:
	cargo run --bin httpstat -- https://www.cloudflare.com/

bloat:
	cargo bloat --release --crates

fmt:
	cargo fmt

outdated:
	cargo outdated

test:
	cargo test

msrv:
	cargo msrv list

release:
	cargo build --release

changelog:
	git cliff --config cliff.toml --output CHANGELOG.md

# Versions. `make version-patch`, `make version-minor` or `make version-major`
# set the next version in Cargo.toml and Cargo.lock, and write the changelog
# with the commits since the last tag under that version. Nothing is committed
# or tagged: look the changes over, then commit and tag them as the last lines
# of the output say.
VERSION := $(shell sed -n 's/^version = "\([0-9.]*\)"/\1/p' Cargo.toml | head -n 1)
MAJOR := $(word 1,$(subst ., ,$(VERSION)))
MINOR := $(word 2,$(subst ., ,$(VERSION)))
PATCH := $(word 3,$(subst ., ,$(VERSION)))

version-patch:
	@$(MAKE) --no-print-directory version NEXT=$(MAJOR).$(MINOR).$(shell echo $$(($(PATCH) + 1)))
version-minor:
	@$(MAKE) --no-print-directory version NEXT=$(MAJOR).$(shell echo $$(($(MINOR) + 1))).0
version-major:
	@$(MAKE) --no-print-directory version NEXT=$(shell echo $$(($(MAJOR) + 1))).0.0

version:
	@test -n "$(NEXT)" || { echo "Use version-patch, version-minor or version-major."; exit 1; }
	@test -n "$(PATCH)" || { echo "The version in Cargo.toml is not x.y.z: $(VERSION)"; exit 1; }
	@git diff --quiet HEAD -- || { echo "Commit or stash the changes first: the changelog is made of the commits."; exit 1; }
	@command -v git-cliff >/dev/null || { echo "git-cliff is needed: cargo install git-cliff"; exit 1; }
	@! git rev-parse -q --verify "refs/tags/v$(NEXT)" >/dev/null || { echo "v$(NEXT) is a tag already."; exit 1; }
	@perl -pi -e 's/^version = "\Q$(VERSION)\E"/version = "$(NEXT)"/' Cargo.toml
	@cargo metadata --format-version 1 --offline >/dev/null
	@git cliff --config cliff.toml --tag v$(NEXT) --output CHANGELOG.md
	@echo "$(VERSION) -> $(NEXT). Look the changes over (git diff), then:"
	@echo "  git commit -am 'chore: version $(NEXT)'"
	@echo "  git tag v$(NEXT)"

.PHONY: lint dev bloat fmt outdated test msrv release changelog version version-patch version-minor version-major