FROM alpine:3.22
RUN apk add --no-cache openvpn
COPY server.conf auth.sh /etc/openvpn/
RUN chmod 755 /etc/openvpn/auth.sh
EXPOSE 1194/udp
CMD ["openvpn", "--config", "/etc/openvpn/server.conf"]
