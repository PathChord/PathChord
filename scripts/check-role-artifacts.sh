#!/bin/sh
set -eu

root_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root_dir"
artifact_dir=${1:-"$root_dir/target/release"}
ingress_tree=$(cargo tree --offline --locked -p pathchord-ingressd --edges normal --prefix none)
if printf '%s\n' "$ingress_tree" | grep -Eq '^pathchord-(egressd?|e2e) '; then
	echo "Ingress artifact unexpectedly depends on Egress or the end-to-end tests" >&2
	exit 1
fi
egress_tree=$(cargo tree --offline --locked -p pathchord-egressd --edges normal --prefix none)
if printf '%s\n' "$egress_tree" | grep -Eq '^pathchord-(ingressd?|transit|e2e) '; then
	echo "Egress artifact unexpectedly depends on Ingress, Transit or the end-to-end tests" >&2
	exit 1
fi

for binary in pathchord-ingressd pathchord-egressd pathchordctl; do
	path="$artifact_dir/$binary"
	[ -x "$path" ] || {
		echo "missing role artifact: $path" >&2
		exit 1
	}
	# A standalone cargo tree cannot detect features unified by a combined
	# build. Check the actual Cargo inputs when inspecting a build directory.
	if [ -f "$path.d" ]; then
		if grep -Fq 'pathchord-control/src/web_gateway.rs' "$path.d"; then
			if [ "$binary" = pathchordctl ]; then
				echo "CLI was built with Web Gateway support" >&2
				exit 1
			fi
		elif [ "$binary" != pathchordctl ]; then
			echo "$binary was built without Web Gateway support" >&2
			exit 1
		fi
	fi
	version=$("$path" --version)
	printf '%s\n' "$version"
done

ingress_version=$("$artifact_dir/pathchord-ingressd" --version | awk '{print $2}')
egress_version=$("$artifact_dir/pathchord-egressd" --version | awk '{print $2}')
ctl_version=$("$artifact_dir/pathchordctl" --version | awk '{print $2}')
[ "$ingress_version" = "$egress_version" ]
[ "$ingress_version" = "$ctl_version" ]
printf '%s\n' "role artifact dependency and version checks passed"
