# OpenSSH test servers for tests/integration/test_docker_ssh.py.
# Alpine 3.22+ ships OpenSSH 10.x, whose default KexAlgorithms put
# mlkem768x25519-sha256 first. KEX is passed per service via sshd -o.
FROM alpine:3.22
RUN apk add --no-cache openssh-server && ssh-keygen -A
EXPOSE 22
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
