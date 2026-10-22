#!/bin/sh
# Services that the proxy-mode tests reach through the tunnel (10.88.0.1).
httpd -f -p 8080 -h /www &
dnsmasq --bind-dynamic --listen-address=10.88.0.1 --no-resolv --no-hosts --host-record=app.e2e.test,10.88.0.1 --log-facility=- &
iperf3 -s -D
python3 /etc/openvpn/sink.py &
exec openvpn --config /etc/openvpn/server.conf
