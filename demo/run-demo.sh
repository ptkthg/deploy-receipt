#!/usr/bin/env bash
# Demo de 2 minutos do Recibo de Deploy.
#
#   1. CI builda a imagem A, publica registry:5000/app:1.0 e aprova o digest A.
#   2. vps1, vps2 e vps3 sobem a imagem A.
#   3. Alguém republica a MESMA tag app:1.0 com a imagem B.
#   4. vps3 é reiniciada com pull e passa a rodar B; vps2 ganha um build local.
#   5. O CI continua verde. O Recibo aponta quem saiu da aprovação.
#
# Uso: demo/run-demo.sh [--explain]       (TRIVY=1 para scan real em vez da fixture)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="$HERE/.state"
DC=(docker compose -f "$HERE/docker-compose.yml")
EXPLAIN="${1:-}"
case "$EXPLAIN" in ''|--explain) ;; *) echo "uso: $0 [--explain]" >&2; exit 2 ;; esac

step() { printf '\n\033[1;36m▶ %s\033[0m\n' "$*"; }
ci() { "${DC[@]}" exec -T ci "$@"; }
vps() { local h="$1"; shift; "${DC[@]}" exec -T "$h" "$@"; }

wait_docker() {
  for _ in $(seq 1 60); do
    "${DC[@]}" exec -T "$1" docker info >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "docker não subiu em $1" >&2; return 1
}

deploy() { # deploy <vps>: sobe o compose com pull (o que um deploy por tag faz)
  vps "$1" sh -c 'mkdir -p /srv/app && cat > /srv/app/compose.yaml' < "$HERE/app/compose.yaml"
  vps "$1" docker compose -p demo -f /srv/app/compose.yaml up -d --pull always --force-recreate --quiet-pull
}

step "Preparando chave SSH somente leitura e laboratório"
mkdir -p "$STATE" "$STATE/approvals"
[ -f "$STATE/receipt" ] || ssh-keygen -q -t ed25519 -N "" -C deploy-receipt-demo -f "$STATE/receipt"
"${DC[@]}" up -d --build --quiet-pull
for s in ci vps1 vps2 vps3; do wait_docker "$s"; done

: > "$STATE/known_hosts"
for i in 1 2 3; do
  key="$(vps "vps$i" cat /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $1" "$2}')"
  echo "[127.0.0.1]:220$i $key" >> "$STATE/known_hosts"
done

step "CI: build da versão A, push e aprovação do digest"
ci docker build -q --build-arg VERSION=A -t registry:5000/app:1.0 /src >/dev/null
ci docker push -q registry:5000/app:1.0 >/dev/null
DIGEST_A="$(ci docker inspect --format '{{index .RepoDigests 0}}' registry:5000/app:1.0 | sed 's/.*@//' | tr -d '\r')"
echo "  digest aprovado: $DIGEST_A"

# O scan é amarrado ao DIGEST, nunca à tag.
SCAN="$STATE/trivy-a.json"
if [ "${TRIVY:-0}" = "1" ]; then
  ci docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest \
    image -q --format json "registry:5000/app@$DIGEST_A" > "$SCAN"
else
  # Fixture de demonstração (sem vulnerabilidades), preenchida com o digest real.
  sed "s/__DIGEST__/$DIGEST_A/g" "$HERE/fixtures/trivy-clean.json" > "$SCAN"
fi
deploy-receipt approve --service web --image registry:5000/app:1.0 --digest "$DIGEST_A" \
  --scan-report "$SCAN" --commit demo-commit-a --workflow-run demo-run-1 \
  --out "$STATE/approvals/web.json"

step "Deploy da versão A em vps1, vps2 e vps3"
for h in vps1 vps2 vps3; do deploy "$h"; done

step "Incidente: alguém republica a MESMA tag app:1.0 com a versão B"
ci docker build -q --build-arg VERSION=B -t registry:5000/app:1.0 /src >/dev/null
ci docker push -q registry:5000/app:1.0 >/dev/null
echo "  (o pipeline que aprovou A continua verde)"

step "vps3 reinicia com pull e passa a rodar B; vps2 recebe um build local"
deploy vps3
vps vps2 sh -c 'printf "FROM registry:5000/app:1.0\nLABEL hotfix=manual\n" | docker build -q -t registry:5000/app:1.0 - >/dev/null'
vps vps2 docker compose -p demo -f /srv/app/compose.yaml up -d --force-recreate --quiet-pull

cat > "$STATE/hosts.yaml" <<EOF
defaults:
  user: receipt
  key: receipt
  known_hosts: known_hosts
  project: demo
hosts:
  - {name: vps1, host: 127.0.0.1, port: 2201}
  - {name: vps2, host: 127.0.0.1, port: 2202}
  - {name: vps3, host: 127.0.0.1, port: 2203}
EOF

step "Recibo de Deploy (somente leitura via SSH)"
set +e
deploy-receipt verify --approvals "$STATE/approvals" --hosts "$STATE/hosts.yaml" --out "$STATE/out" ${EXPLAIN:+"$EXPLAIN"}
rc=$?
set -e
echo "exit code: $rc  (0 = tudo verificado, 10 = divergente, 11 = sem evidência, 3 = erro)"
echo "relatórios: $STATE/out/report.json e report.md"
echo "para derrubar o laboratório: docker compose -f $HERE/docker-compose.yml down -v"
exit "$rc"
