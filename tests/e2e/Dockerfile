FROM alpine:3.22
RUN apk add --no-cache openvpn dnsmasq iperf3 busybox-extras python3
COPY server.conf auth.sh entrypoint.sh sink.py /etc/openvpn/
RUN chmod 755 /etc/openvpn/auth.sh /etc/openvpn/entrypoint.sh \
    && mkdir -p /www \
    && echo "hello from the tunnel" > /www/index.html \
    && dd if=/dev/zero of=/www/big.bin bs=1M count=256 2>/dev/null
EXPOSE 1194/udp
CMD ["/etc/openvpn/entrypoint.sh"]
