# Real Postfix 3.11 + Dovecot 2.4 on OpenSSL 3.5 for tests/integration/test_docker_mail.py.
# One image; each compose service picks the daemon and its TLS configuration.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache postfix dovecot dovecot-pop3d openssl \
 && openssl version && postconf -d mail_version && dovecot --version \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
      -keyout /etc/ssl/mail.key -out /etc/ssl/mail.pem -days 30 \
      -subj /CN=mail.example.test -addext subjectAltName=DNS:mail.example.test \
 && postconf -e \
      "myhostname=mail.example.test" \
      "inet_protocols=ipv4" \
      "maillog_file=/dev/stdout" \
      "smtpd_tls_security_level=may" \
      "smtpd_tls_chain_files=/etc/ssl/mail.key,/etc/ssl/mail.pem"

COPY dovecot.conf /etc/dovecot/dovecot.conf

# Postfix by default; Dovecot services override the command.
CMD ["postfix", "start-fg"]
