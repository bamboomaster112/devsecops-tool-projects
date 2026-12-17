# expect: SC2045,SC2086
# why: Hadolint runs ShellCheck on every RUN line. Unquoted variables and parsing "ls" output
#      break on odd file names, which is how path tricks and injection start.
FROM debian:12-slim
RUN for f in $(ls /etc/*.conf); do cp $f /tmp/; done
