FROM alpine:3.19

RUN apk add --no-cache squid bash curl ca-certificates

COPY squid.conf /etc/squid/squid.conf
COPY allowed_domains.txt /etc/squid/allowed_domains.txt

RUN chmod 0644 /etc/squid/squid.conf /etc/squid/allowed_domains.txt \
    && chown -R squid:squid /var/log/squid /etc/squid

EXPOSE 3128

USER squid

CMD ["squid", "-N", "-f", "/etc/squid/squid.conf"]
