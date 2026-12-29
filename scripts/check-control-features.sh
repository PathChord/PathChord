#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

# Resolve each consumer separately, just as in the release builds. A workspace
# query would combine the daemons' features with the CLI's dependency graph.
check_features() {
	package=$1
	expected=$2
	dependency=$3
	wanted=$4
	shift 4
	features=$(cargo tree --locked "$@" -p "$package" --edges normal \
		--invert "$dependency" --depth 0 --format '{f}')
	for feature in $wanted; do
		case ",$features," in
			*,"$feature",*) actual=enabled ;;
			*) actual=disabled ;;
		esac
		echo "$package: $dependency/$feature $actual"
		if [ "$actual" != "$expected" ]; then
			echo "expected $dependency/$feature $expected for $package" >&2
			exit 1
		fi
	done
}

control_features="web-gateway service-signals"
check_features pathchord-ingressd enabled pathchord-control "$control_features"
check_features pathchord-egressd enabled pathchord-control "$control_features"
check_features pathchordctl disabled pathchord-control "$control_features"
check_features pathchord-desktop disabled pathchord-control "$control_features" --manifest-path desktop/src-tauri/Cargo.toml

# The desktop MCP service handles signals itself. Only the CLI must also
# exclude Tokio's signal support from its entire normal dependency graph.
check_features pathchordctl disabled tokio signal
