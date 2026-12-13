#!/usr/bin/env bash
set -euo pipefail
test "$(hostname)" = commutator-server
run=$2
[[ "$run" =~ ^[0-9a-f]{10}$ ]]
lab=/opt/commutator-stand
dir="$lab/evidence/$run"
temp="/run/commutator-directions-$run"
vpn="commutator-work-$run"
site="commutator-sites-$run"
third="commutator-third-$run"
exec 9>/run/commutator-directions.lock
flock -x 9
capture() {
    systemd-run --quiet --unit="commutator-capture-$1-$run" -p KillSignal=SIGINT -p "StandardError=append:$dir/$1.capture.log" /usr/bin/tcpdump -Z root -i "$2" -n -s 0 -U -w "$dir/$1.pcap" 'port 53 or port 443 or port 8443 or port 1194 or port 1195 or port 1196'
}
case "$1" in
setup)
    if compgen -G '/run/commutator-directions-*' >/dev/null; then
        echo 'Restore the previous directions run first.' >&2
        exit 1
    fi
    mkdir -p "$dir"
    exec >"$dir/setup-linux.log" 2>&1
    set -x
    install -d -m 0700 "$temp"
    sed -e 's/^port .*/port 1195/' -e 's/^dev .*/dev tun1/' -e 's/10\.84\.0\./10.85.0./g' "$lab/server.conf" >"$temp/work.conf"
    printf '%s\n' 'push "route 198.51.100.33 255.255.255.255"' 'push "dhcp-option DOMAIN server.commutator.test"' >>"$temp/work.conf"
    systemd-run --quiet --unit="$vpn" /usr/sbin/openvpn --config "$temp/work.conf"
    for ((i=0; i<30; i++)); do
        if ip -4 addr show dev tun1 2>/dev/null | grep -q 10.85.0.1; then break; fi
        sleep 0.25
    done
    ip -4 addr show dev tun1 | grep -q 10.85.0.1
    sed -e 's/^port .*/port 1196/' -e 's/^dev .*/dev tun2/' -e 's/10\.84\.0\./10.86.0./g' \
        -e '/^[[:space:]]*push.*dhcp-option DNS/d' "$lab/server.conf" >"$temp/third.conf"
    printf '%s\n' 'push "dhcp-option DNS 10.86.0.1"' >>"$temp/third.conf"
    systemd-run --quiet --unit="$third" /usr/sbin/openvpn --config "$temp/third.conf"
    for ((i=0; i<30; i++)); do
        if ip -4 addr show dev tun2 2>/dev/null | grep -q 10.86.0.1; then break; fi
        sleep 0.25
    done
    ip -4 addr show dev tun2 | grep -q 10.86.0.1
    for last in 22 23 25 33 34 35 36; do ip address add "198.51.100.$last/32" dev lo; done
    ip -6 address add 2001:db8:88::1/64 dev stand0 nodad
    ip -6 address add 2001:db8:88::20/64 dev stand0 nodad
    printf '%s\n' 'keyUsage=digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' \
        'subjectAltName=DNS:*.site.commutator.test,DNS:site.commutator.test,DNS:*.direct.commutator.test,DNS:direct.commutator.test,DNS:*.work.direct.commutator.test,DNS:work.direct.commutator.test,DNS:*.third.commutator.test,DNS:third.commutator.test,DNS:*.server.commutator.test' >"$temp/tls.ext"
    openssl x509 -req -sha256 -days 7 -in "$lab/website.csr" -CA "$lab/ca.crt" -CAkey "$lab/ca.key" \
        -set_serial "0x$run" -extfile "$temp/tls.ext" -out "$temp/tls.crt"
    ln -s "$lab/website.key" "$temp/website.key"
    cp "$temp/tls.crt" "$temp/website.crt"
    install -m 0600 /root/commutator-directions-services.py "$temp/services.py"
    systemctl stop commutator-stand-site.service
    systemd-run --quiet --unit="$site" --property="WorkingDirectory=$temp" /usr/bin/python3 -u "$temp/services.py"
    capture outer stand0
    capture personal tun0
    capture work tun1
    capture third tun2
    for ((i=0; i<25; i++)); do
        if [[ -s "$dir/outer.pcap" && -s "$dir/personal.pcap" && -s "$dir/work.pcap" && -s "$dir/third.pcap" ]]; then exit 0; fi
        sleep 0.25
    done
    exit 1
    ;;
pause)
    systemctl kill --signal=STOP "$vpn"
    ;;
resume)
    systemctl kill --signal=CONT "$vpn"
    ;;
finish)
    # A previous finish or a guest reboot can leave captures without active fixtures.
    # Only the run that prepared the shared addresses may remove them.
    [[ -d "$temp" ]] || exit 0
    failure=0
    for name in outer personal work third; do
        systemctl stop "commutator-capture-$name-$run" || true
        if [[ -s "$dir/$name.pcap" ]]; then
            TZ=UTC tcpdump -nn -tttt -r "$dir/$name.pcap" >"$dir/$name.txt" || failure=1
        fi
    done
    systemctl kill --signal=CONT "$vpn" || true
    systemctl stop "$site" "$vpn" "$third" || true
    for last in 22 23 25 33 34 35 36; do ip address del "198.51.100.$last/32" dev lo || true; done
    ip -6 address del 2001:db8:88::20/64 dev stand0 || true
    ip -6 address del 2001:db8:88::1/64 dev stand0 || true
    systemctl start commutator-stand-site.service
    if [[ -d "$temp" ]]; then
        rm -f "$temp/third.conf" "$temp/work.conf" "$temp/tls.ext" "$temp/tls.crt" "$temp/website.crt" "$temp/website.key" "$temp/services.py"
        rmdir "$temp"
    fi
    exit "$failure"
    ;;
*) exit 2 ;;
esac
