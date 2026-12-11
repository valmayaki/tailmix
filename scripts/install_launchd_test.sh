#!/bin/sh
# Tests restart_launchd_service from install.sh against a stub launchctl that,
# like launchd, keeps the old job for a moment after bootout returns and
# refuses a bootstrap during that window.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/tailmix-launchd-test.XXXXXX")
trap 'rm -rf "$stage"' EXIT HUP INT TERM
mkdir -p "$stage/bin"

cat > "$stage/bin/launchctl" <<'STUB'
#!/bin/sh
state=$STUB_STATE
case $1 in
bootout)
	# The job stays visible to two more "print" calls after bootout returns.
	echo 2 > "$state/lingering"
	echo bootout >> "$state/calls"
	;;
print)
	left=$(cat "$state/lingering" 2>/dev/null || echo 0)
	if [ "$left" -gt 0 ]; then
		echo $((left - 1)) > "$state/lingering"
		exit 0
	fi
	exit 113
	;;
bootstrap)
	echo bootstrap >> "$state/calls"
	left=$(cat "$state/lingering" 2>/dev/null || echo 0)
	if [ "$left" -gt 0 ]; then
		echo "Bootstrap failed: 5: Input/output error" >&2
		exit 5
	fi
	echo loaded > "$state/result"
	;;
*) echo "unexpected launchctl $*" >&2; exit 64 ;;
esac
STUB
chmod +x "$stage/bin/launchctl"

# Load only the function under test; running install.sh would install.
sed -n '/^restart_launchd_service() {$/,/^}$/p' "$repo_root/scripts/install.sh" > "$stage/fn.sh"
grep -q restart_launchd_service "$stage/fn.sh" || { echo "restart_launchd_service not found in install.sh" >&2; exit 1; }

STUB_STATE=$stage PATH="$stage/bin:$PATH" sh -eu -c '. "$1"; restart_launchd_service io.github.maisem.tailmixd /dev/null' sh "$stage/fn.sh" || {
	echo "restart_launchd_service failed while the old job was still unloading" >&2
	exit 1
}
test "$(cat "$stage/result")" = loaded
