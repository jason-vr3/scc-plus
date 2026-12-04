#!/bin/sh
# udhcpc-noroute.sh - SCC-plus per-interface DHCP script
# Iron rule: ONLY configure IP/MTU on $interface, NEVER add default route or touch /etc/resolv.conf.
# DNS is written per-interface to /run/udhcpc-${interface}.dns for display/diagnostics only.

DNS_FILE="/run/udhcpc-${interface}.dns"

mask_to_cidr() {
    local m="$1" cidr=0 octet n=0 phase=0 add
    for octet in $(echo "$m" | tr '.' ' '); do
        n=$((n + 1))
        [ "$n" -gt 4 ] && return 1
        case "$octet" in
            255) add=8 ;; 254) add=7 ;; 252) add=6 ;; 248) add=5 ;;
            240) add=4 ;; 224) add=3 ;; 192) add=2 ;; 128) add=1 ;;
            0)   add=0 ;;
            *)   return 1 ;;
        esac
        if [ "$add" -eq 8 ]; then
            [ "$phase" -eq 0 ] || return 1
        elif [ "$add" -gt 0 ]; then
            [ "$phase" -eq 0 ] || return 1
            phase=1
        else
            [ "$phase" -eq 0 ] && phase=2
        fi
        cidr=$((cidr + add))
    done
    [ "$n" -eq 4 ] || return 1
    echo "$cidr"
}

case "$1" in
    bound|renew)
        [ -n "$ip" ] || exit 1
        CIDR=""
        if [ -n "$mask" ]; then
            case "$mask" in
                ''|*[!0-9]*) ;;
                *) [ "$mask" -ge 0 ] 2>/dev/null && [ "$mask" -le 32 ] 2>/dev/null && CIDR="$mask" ;;
            esac
        fi
        if [ -z "$CIDR" ] && [ -n "$subnet" ]; then
            CIDR=$(mask_to_cidr "$subnet") || CIDR="32"
        fi
        [ -n "$CIDR" ] || CIDR="32"

        ip -4 addr flush dev "$interface"
        ip -4 addr add "$ip/$CIDR" dev "$interface"
        [ -n "$mtu" ] && ip link set dev "$interface" mtu "$mtu"
        ip link set "$interface" up

        if [ -n "$dns" ]; then
            # shellcheck disable=SC2086
            printf '%s\n' $dns > "$DNS_FILE"
        else
            rm -f "$DNS_FILE"
        fi
        ;;
    deconfig|nak)
        ip -4 addr flush dev "$interface"
        rm -f "$DNS_FILE"
        ;;
esac
exit 0
