# OpenSSH test servers for tests/integration/test_docker_ssh.py.
# Alpine 3.22+ ships OpenSSH 10.x, whose default KexAlgorithms put
# mlkem768x25519-sha256 first. KEX is passed per service via sshd -o.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache openssh-server && ssh-keygen -A
EXPOSE 22
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
