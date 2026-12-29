#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

# Resolve each consumer separately, just as in the release builds. A workspace
# query would combine the daemons' features with the CLI's dependency graph.
check_gateway() {
	package=$1
	expected=$2
	shift 2
	features=$(cargo tree --locked "$@" -p "$package" --edges normal \
		--invert pathchord-control --depth 0 --format '{f}')
	case ",$features," in
		*,web-gateway,*) actual=enabled ;;
		*) actual=disabled ;;
	esac
	echo "$package: web-gateway $actual"
	if [ "$actual" != "$expected" ]; then
		echo "expected web-gateway $expected for $package" >&2
		exit 1
	fi
}

check_gateway pathchord-ingressd enabled
check_gateway pathchord-egressd enabled
check_gateway pathchordctl disabled
check_gateway pathchord-desktop disabled --manifest-path desktop/src-tauri/Cargo.toml
