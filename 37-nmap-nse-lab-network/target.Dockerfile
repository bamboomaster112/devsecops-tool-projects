# One small image for the four lab hosts: each container runs one of these services (see run.sh).
FROM alpine:3.22
RUN apk add --no-cache vsftpd redis openssh-server nginx python3 \
 && ssh-keygen -A >/dev/null \
 && adduser -D ops && echo 'ops:ops' | chpasswd \
 && mkdir -p /srv/ftp /srv/debug /run/nginx
WORKDIR /srv
