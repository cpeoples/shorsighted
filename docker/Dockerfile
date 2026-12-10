# OpenSSL 3.5+ s_server images for the @pytest.mark.docker SSD-KEX tests.
# Alpine 3.24 ships OpenSSL 3.5.x, which negotiates X25519MLKEM768.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache openssl \
 && openssl version \
 && mkdir -p /srv/tls \
 && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
      -keyout /srv/tls/key.pem -out /srv/tls/cert.pem -days 30 \
      -subj /CN=localhost -addext subjectAltName=DNS:localhost

WORKDIR /srv/tls
EXPOSE 4433
# Overridden per service in docker-compose.yml.
CMD ["openssl", "s_server", "-accept", "4433", "-cert", "cert.pem", "-key", "key.pem", "-www"]
