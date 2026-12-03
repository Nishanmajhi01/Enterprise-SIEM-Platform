#!/bin/sh
# Install as an operator-owned OpenSSH ForceCommand on a dedicated appliance.
set -eu
set -f
IFS=' '
set -- ${SSH_ORIGINAL_COMMAND-}
[ "$#" -ge 2 ] && [ "$1" = nexus-firewall ] || exit 64
table=SIEM_BLOCKLIST
case "$2" in
    list)
        [ "$#" -eq 2 ] || exit 64
        result=$(/sbin/pfctl -t "$table" -T show) || exit 1
        printf '%s\n' NEXUS_TABLE_V1 "$result"
        ;;
    add|delete)
        [ "$#" -eq 3 ] || exit 64
        case "$3" in *[!0-9.]*) exit 64 ;; esac
        printf '%s\n' "$3" | /usr/bin/awk -F. '
            NF != 4 { exit 1 }
            { for (i=1; i<=4; i++) if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255) exit 1 }
        ' || exit 64
        /sbin/pfctl -t "$table" -T "$2" "$3" >/dev/null
        printf '%s\n' NEXUS_OK_V1
        ;;
    *) exit 64 ;;
esac
