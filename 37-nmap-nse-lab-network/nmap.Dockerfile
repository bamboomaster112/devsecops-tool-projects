# Nmap with its NSE scripts, from Alpine's packages.
FROM alpine:3.22
RUN apk add --no-cache nmap nmap-scripts nmap-nselibs
ENTRYPOINT ["nmap"]
