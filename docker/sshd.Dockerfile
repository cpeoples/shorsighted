# OpenSSH test servers for tests/integration/test_docker_ssh.py.
# Alpine 3.22+ ships OpenSSH 10.x, whose default KexAlgorithms put
# mlkem768x25519-sha256 first. KEX is passed per service via sshd -o.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
RUN apk add --no-cache openssh-server && ssh-keygen -A
EXPOSE 22
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
