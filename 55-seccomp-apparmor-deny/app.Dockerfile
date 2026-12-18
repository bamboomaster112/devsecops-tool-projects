# A status page served by BusyBox httpd. strace is in the image only so the lab can record which system calls
# the server makes; a production image would leave it out.
FROM alpine:3.22
RUN apk add --no-cache busybox-extras strace >/dev/null \
 && mkdir -p /www && echo '<h1>kbx55 status page</h1>' > /www/index.html
EXPOSE 8080
CMD ["httpd", "-f", "-p", "8080", "-h", "/www"]
