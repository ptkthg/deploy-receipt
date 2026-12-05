# "VPS" de demonstração: Docker-in-Docker + sshd com chave somente leitura.
FROM docker:27-dind

RUN apk add --no-cache --upgrade openssh-server openssh-client-default
RUN (getent group docker >/dev/null || addgroup -S docker) \
 && adduser -D -s /bin/sh receipt \
 && addgroup receipt docker \
 && sed -i 's/^receipt:!/receipt:*/' /etc/shadow \
 && mkdir -p /home/receipt/.ssh && chmod 700 /home/receipt/.ssh

COPY scripts/receipt-collect /usr/local/bin/receipt-collect
COPY demo/vps/entrypoint.sh /usr/local/bin/vps-entrypoint
COPY demo/vps/sshd_config /etc/ssh/sshd_config
RUN chmod 755 /usr/local/bin/receipt-collect /usr/local/bin/vps-entrypoint

EXPOSE 22
ENTRYPOINT ["vps-entrypoint"]
