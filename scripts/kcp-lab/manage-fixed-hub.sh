#!/bin/sh
# Offline native installer. Generated packages contain a matching copy.
set -eu
umask 077
ROOT=/opt/polar-kcp
OWNER_UID=0
LABEL=ai.polar.kcpfwd
UNIT=polar-kcpfwd.service
MARKER=polar-kcp-managed-v1
OS=$(uname -s)
case "$OS" in
  Darwin) SERVICE=/Library/LaunchDaemons/ai.polar.kcpfwd.plist; GROUP=wheel ;;
  Linux) SERVICE=/etc/systemd/system/polar-kcpfwd.service; GROUP=root ;;
  *) echo 'unsupported host OS' >&2; exit 2 ;;
esac
BACKUPS=$ROOT/backups
LOCK=$ROOT/.operation-lock
die() { echo "$*" >&2; exit 1; }
hash() {
  if [ "$OS" = Darwin ]; then shasum -a 256 "$1" | awk '{print $1}';
  else sha256sum "$1" | awk '{print $1}'; fi
}
active() {
  if [ "$OS" = Darwin ]; then launchctl print "system/$LABEL" >/dev/null 2>&1;
  else systemctl is-active --quiet "$UNIT"; fi
}
stop() {
  if [ "$OS" = Darwin ]; then
    if active; then launchctl bootout "system/$LABEL"; fi
  else
    load=$(systemctl show "$UNIT" -p LoadState --value) || return 1
    if [ "$load" != not-found ] && [ -n "$load" ]; then systemctl stop "$UNIT"; fi
  fi
}
reload() { if [ "$OS" = Linux ]; then systemctl daemon-reload; fi; }
enable() {
  if [ "$OS" = Darwin ]; then launchctl enable "system/$LABEL";
  else systemctl enable "$UNIT"; fi
}
disable() {
  if [ "$OS" = Darwin ]; then launchctl disable "system/$LABEL";
  else systemctl disable "$UNIT"; fi
}
start() {
  if [ "$OS" = Darwin ]; then launchctl bootstrap system "$SERVICE";
  else systemctl start "$UNIT"; fi
}
ports_free() {
  if [ "$OS" = Darwin ]; then
    if sockets=$(lsof -nP -iUDP:"$listen_port" -iUDP:"$kcp_port" 2>&1); then return 1;
    else result=$?; [ "$result" -eq 1 ] && [ -z "$sockets" ]; fi
  else
    sockets=$(ss -H -uan) || return 1
    printf '%s\n' "$sockets" | awk -v a="$listen_port" -v b="$kcp_port" \
      '$4 ~ (":" a "$") || $4 ~ (":" b "$") {busy=1} END {exit busy}'
  fi
}
wait_ports_free() {
  attempt=0
  while [ "$attempt" -lt 40 ]; do
    if ports_free; then return 0; fi
    attempt=$((attempt + 1))
    sleep .25
  done
  return 1
}
check_started() {
  sleep 2
  if [ "$OS" = Darwin ]; then
    # A loaded launchd job may be crash-looping. Require a currently running PID.
    launchctl print "system/$LABEL" | grep -Eq '^[[:space:]]*pid = [1-9][0-9]*$'
  else active; fi
}
owned_service() {
  [ ! -L "$SERVICE" ] && [ -f "$SERVICE" ] && grep -Fq "$MARKER" "$SERVICE"
}
unlock() {
  rm -f "$LOCK/owner"
  rmdir "$LOCK"
}
lock() {
  mkdir "$LOCK" 2>/dev/null || die "another operation or stale lock exists: $LOCK (inspect owner before removing)"
  printf 'pid=%s\nhost=%s\n' "$$" "$(uname -n)" > "$LOCK/owner"
  trap unlock EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
}
put_service() {
  staged=$(mktemp "$SERVICE.new.XXXXXX") || return 1
  if ! install -m 644 "$1" "$staged" || ! chown "0:$GROUP" "$staged"; then
    rm -f "$staged"
    return 1
  fi
  mv -f "$staged" "$SERVICE"
}
restore() {
  backup=$1
  if [ -e "$SERVICE" ] || [ -L "$SERVICE" ]; then
    [ ! -L "$SERVICE" ] || return 1
    current=$(hash "$SERVICE")
    previous=''
    if [ -f "$backup/service.previous" ]; then previous=$(hash "$backup/service.previous"); fi
    [ "$current" = "$(cat "$backup/new-service.sha256")" ] || [ "$current" = "$previous" ] || return 1
  fi
  stop || return 1
  if [ -f "$backup/service.previous" ]; then
    put_service "$backup/service.previous" || return 1
    reload || return 1
    if [ "$OS" = Darwin ]; then
      # A loaded job can also be disabled. Bootstrap while enabled, then restore its override.
      enable || return 1
      if [ -f "$backup/prior-active" ]; then start || return 1; fi
      if [ ! -f "$backup/prior-enabled" ]; then disable || return 1; fi
    else
      if [ -f "$backup/prior-enabled" ]; then enable || return 1; else disable || return 1; fi
      if [ -f "$backup/prior-active" ]; then start || return 1; fi
    fi
  else
    if [ "$OS" = Linux ] && [ -f "$SERVICE" ]; then disable || return 1; fi
    rm -f "$SERVICE" || return 1
    reload || return 1
    if [ "$OS" = Darwin ]; then
      if [ -f "$backup/prior-disabled" ]; then disable || return 1; else enable || return 1; fi
    fi
  fi
}

command=${1:-help}
case "$command" in
  help|--help|-h)
    echo 'usage: sudo sh manage-fixed-hub.sh install PACKAGE_DIRECTORY'
    echo '       sudo sh manage-fixed-hub.sh status'
    echo '       sudo sh manage-fixed-hub.sh rollback /opt/polar-kcp/backups/BACKUP'
    exit 0 ;;
  status)
    if [ "$OS" = Darwin ]; then
      info=$(launchctl print "system/$LABEL")
      printf '%s\n' "$info" | grep -E '^[[:space:]]*(state|pid|runs|last exit code|path) ='
    else systemctl show "$UNIT" -p ActiveState -p SubState -p MainPID -p Result -p NRestarts -p FragmentPath; fi
    exit $? ;;
  install|rollback) [ "$(id -u)" -eq 0 ] || die 'installation/rollback requires sudo' ;;
  *) die 'unknown command; use --help' ;;
esac

if [ "$command" = rollback ]; then
  [ "$#" -eq 2 ] || die 'rollback needs one backup directory'
  backup=$(cd "$2" && pwd -P)
  backups_real=$(cd "$BACKUPS" && pwd -P)
  [ "$(dirname "$backup")" = "$backups_real" ] || die 'backup must be directly under the managed backups directory'
  [ "$(cat "$backup/managed")" = "$MARKER" ] || die 'unrecognized backup'
  [ ! -e "$backup/rolled-back" ] || die 'this backup has already been restored'
  lock
  owned_service || die 'current service is not owned by this installer'
  [ "$(hash "$SERVICE")" = "$(cat "$backup/new-service.sha256")" ] || die 'service changed since installation; preserve it for review'
  restore "$backup" || die "rollback failed; preserved backup: $backup"
  : > "$backup/rolled-back"
  echo "restored previous service state from $backup"
  exit 0
fi

[ "$#" -eq 2 ] || die 'install needs one generated package directory'
package=$(cd "$2" && pwd -P)
for file in settings kcpfwd run key service manage-fixed-hub.sh SHA256SUMS; do
  [ -f "$package/$file" ] && [ ! -L "$package/$file" ] || die "missing regular package file: $file"
done
# Only fixed, known member names are accepted; no paths from an untrusted checksum file.
[ "$(wc -l < "$package/SHA256SUMS" | tr -d ' ')" = 6 ] || die 'invalid checksum manifest'
for file in settings kcpfwd run key service manage-fixed-hub.sh; do
  expected=$(awk -v name="$file" '$2 == name {print $1}' "$package/SHA256SUMS")
  [ "$(hash "$package/$file")" = "$expected" ] || die "package checksum mismatch: $file"
done
target=$(sed -n '1p' "$package/settings")
arch=$(sed -n '2p' "$package/settings")
user=$(sed -n '3p' "$package/settings")
release=$(sed -n '4p' "$package/settings")
listen_port=$(sed -n '5p' "$package/settings")
kcp_port=$(sed -n '6p' "$package/settings")
[ "$(wc -l < "$package/settings" | tr -d ' ')" = 6 ] || die 'invalid settings'
for port in "$listen_port" "$kcp_port"; do
  case "$port" in ''|*[!0-9]*) die 'invalid UDP port' ;; esac
  [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || die 'UDP port out of range'
done
[ "$listen_port" -ne "$kcp_port" ] || die 'UDP ports must differ'
case "$release" in ''|.*|*[!A-Za-z0-9._-]*) die 'invalid release' ;; esac
case "$user" in ''|root|*[!a-z0-9_-]*) die 'invalid runtime user' ;; esac
case "$OS/$target" in Darwin/macos|Linux/linux) ;; *) die 'package OS differs from host' ;; esac
machine=$(uname -m)
case "$OS/$machine/$arch" in Darwin/arm64/arm64|Linux/aarch64/arm64|Linux/x86_64/x86_64) ;; *) die 'package architecture differs from host' ;; esac
id "$user" >/dev/null 2>&1 || die 'runtime account does not exist'
grep -Fq "$MARKER" "$package/service" || die 'service ownership marker missing'
if [ "$OS" = Darwin ]; then plutil -lint "$package/service" >/dev/null; fi
if [ -e "$SERVICE" ] || [ -L "$SERVICE" ]; then
  owned_service || die 'refusing to replace an unmanaged service'
else
  if [ "$OS" = Darwin ]; then
    if active; then die 'loaded launchd job has no managed service file'; fi
  else
    fragment=$(systemctl show "$UNIT" -p FragmentPath --value)
    [ -z "$fragment" ] || die 'refusing to shadow a service from another location'
  fi
fi
if [ ! -f "$SERVICE" ]; then ports_free || die 'UDP port inspection failed or requested port is occupied'; fi
for directory in "$ROOT" "$ROOT/releases" "$BACKUPS" "$ROOT/logs"; do
  [ ! -L "$directory" ] || die 'managed directories must not be symlinks'
  if [ -e "$directory" ]; then
    [ "$(ls -nd "$directory" | awk '{print $3}')" -eq "$OWNER_UID" ] || die 'managed directories must be root-owned'
  fi
done
if [ -e "$ROOT" ]; then
  [ ! -L "$ROOT/managed" ] || die 'installation marker must not be a symlink'
  [ -f "$ROOT/managed" ] && [ "$(cat "$ROOT/managed")" = "$MARKER" ] || die 'unmanaged installation directory exists'
fi
[ ! -e "$ROOT/releases/$release" ] || die 'release already exists; choose a new release ID'
mkdir -p "$ROOT/releases" "$BACKUPS" "$ROOT/logs"
chmod 755 "$ROOT" "$ROOT/releases"
chmod 700 "$BACKUPS" "$ROOT/logs"
printf '%s\n' "$MARKER" > "$ROOT/managed"
chmod 644 "$ROOT/managed"
lock
installed=$ROOT/releases/$release
mkdir -m 755 "$installed"
install -m 755 "$package/kcpfwd" "$installed/kcpfwd"
install -m 755 "$package/run" "$installed/run"
install -m 600 "$package/key" "$installed/key"
install -m 600 "$package/settings" "$installed/settings"
chown "0:$GROUP" "$installed" "$installed/kcpfwd" "$installed/run" "$installed/settings"
chown "$user" "$installed/key"
# The runtime user may write the log file, but cannot replace it with a symlink.
chown "0:$GROUP" "$ROOT/logs"
chmod 755 "$ROOT/logs"
[ ! -L "$ROOT/logs/forwarder.log" ] || die 'log file must not be a symlink'
touch "$ROOT/logs/forwarder.log"
chown "$user" "$ROOT/logs/forwarder.log"
chmod 600 "$ROOT/logs/forwarder.log"
backup=$BACKUPS/$(date -u +%Y%m%dT%H%M%SZ)-$release
mkdir -m 700 "$backup"
printf '%s\n' "$MARKER" > "$backup/managed"
if [ -f "$SERVICE" ]; then cp -p "$SERVICE" "$backup/service.previous"; fi
if active; then : > "$backup/prior-active"; fi
if [ "$OS" = Darwin ]; then
  if launchctl print-disabled system | grep -Fq '"ai.polar.kcpfwd" => true'; then
    : > "$backup/prior-disabled"
  else : > "$backup/prior-enabled"; fi
else
  if systemctl is-enabled --quiet "$UNIT"; then : > "$backup/prior-enabled"; fi
fi
hash "$package/service" > "$backup/new-service.sha256"
echo "backup: $backup"

transaction=1
failed() {
  code=$?
  trap - EXIT
  trap '' INT TERM HUP
  if [ "$transaction" -eq 1 ]; then
    echo "install failed; restoring $backup" >&2
    if ! restore "$backup"; then echo 'automatic rollback failed; inspect the preserved backup' >&2; fi
  fi
  unlock
  exit "$code"
}
trap failed EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
stop
wait_ports_free || die 'UDP port inspection failed or requested port is still occupied after stop'
put_service "$package/service"
reload
enable
start
check_started || die 'service did not remain running; inspect service logs'
transaction=0
trap - EXIT INT TERM HUP
unlock
echo "installed $release; supervisor running (peer/WireGuard health must be checked separately)"
echo "rollback: sudo sh $package/manage-fixed-hub.sh rollback $backup"
