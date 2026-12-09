# OpenSSH test servers for tests/integration/test_docker_ssh.py.
# Alpine 3.22+ ships OpenSSH 10.x, whose default KexAlgorithms put
# mlkem768x25519-sha256 first. KEX is passed per service via sshd -o.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache openssh-server && ssh-keygen -A
EXPOSE 22
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
