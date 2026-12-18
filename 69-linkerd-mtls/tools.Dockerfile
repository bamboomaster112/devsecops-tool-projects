# One small image for every pod in project 69: busybox httpd for the server, curl for the clients,
# tcpdump for the sniffer that watches the wire.
FROM alpine:3.22
RUN apk add --no-cache curl tcpdump \
 && mkdir -p /www && echo "orders: 3 open, 1 shipped" > /www/index.html
