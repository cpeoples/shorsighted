# OpenSSL 3.5+ s_server images for the @pytest.mark.docker SSD-KEX tests.
# Alpine 3.24 ships OpenSSL 3.5.x, which negotiates X25519MLKEM768.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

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
