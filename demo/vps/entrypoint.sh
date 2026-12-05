#!/bin/sh
set -eu

ssh-keygen -A >/dev/null

# Chave do Recibo presa ao coletor: não abre shell, não faz túnel.
if [ -f /run/receipt/receipt.pub ]; then
  printf 'command="/usr/local/bin/receipt-collect",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s\n' \
    "$(cat /run/receipt/receipt.pub)" > /home/receipt/.ssh/authorized_keys
  chown -R receipt:receipt /home/receipt/.ssh
  chmod 600 /home/receipt/.ssh/authorized_keys
else
  echo "vps-entrypoint: /run/receipt/receipt.pub ausente; sem chave do Recibo" >&2
  exit 1
fi

/usr/sbin/sshd -e

exec dockerd-entrypoint.sh dockerd --insecure-registry registry:5000
