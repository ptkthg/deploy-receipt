# Recibo de Deploy

**Categoria:** DevSecOps · **Linguagem:** Python · **IA:** Claude (só para explicar)

> **O programa que está rodando no servidor é o mesmo que foi analisado e aprovado?**

## O problema, em linguagem simples

Quando você publica um sistema, o GitHub empacota o programa numa "caixa" (uma imagem Docker), analisa essa caixa em busca de falhas de segurança e aprova.

Só que a caixa é encontrada pelo **nome** (por exemplo `app:1.0`), e alguém pode trocar o conteúdo depois mantendo o mesmo nome. O pipeline continua verde, porque ele analisou a caixa original. Um servidor que for reiniciado passa a rodar a caixa trocada, e ninguém percebe.

## O que o agente faz

Ele entra em cada servidor **só para olhar** e compara a "impressão digital" de cada caixa que está rodando com a que foi aprovada. A impressão digital (o *digest* `sha256:`) muda se qualquer byte mudar, então não dá para falsificar.

No fim, cada servidor recebe uma de três respostas:

| Resposta | Significado |
|---|---|
| ✅ **verificado** | roda exatamente a caixa aprovada, com análise de segurança aprovada |
| ❌ **divergente** | roda uma caixa diferente da aprovada, mesmo que o nome seja igual |
| ⚠️ **sem evidência** | não dá para provar: caixa montada no próprio servidor, sem aprovação, programa parado, servidor sem resposta... |

Exemplo real da demonstração:

```
| Host | Serviço | Estado          | Rodando      | Aprovado     | Evidência faltante |
|------|---------|-----------------|--------------|--------------|--------------------|
| vps1 | web     | ✅ verificado    | 407074b9c5ee | 407074b9c5ee | —                  |
| vps2 | web     | ⚠️ sem_evidencia | —            | 407074b9c5ee | digest de registry |
| vps3 | web     | ❌ divergente    | 17a884e61683 | 407074b9c5ee | —                  |
```

## Três regras do projeto

1. **O código decide, a IA só explica.** Quem dá o veredito é código simples e testado. A IA (Claude) recebe o relatório pronto e escreve, em português, o que aconteceu e o que fazer. Ela não acessa os servidores e não muda nenhum resultado. Sem a IA, o relatório sai igual.
2. **Só leitura.** A chave de acesso do agente só consegue rodar um comando de consulta. Tentativas de abrir um terminal, rodar outro comando ou criar túnel são bloqueadas (isso foi testado).
3. **Na dúvida, nunca "verificado".** Qualquer erro, falta de dado ou resposta estranha vira "sem evidência", nunca "verificado".

## Instalar como agente

**Claude Code:**

```
/plugin install deploy-receipt --marketplace ptkthg/agentes
```

(Em versões mais antigas: `/plugin marketplace add ptkthg/agentes` e depois `/plugin install deploy-receipt@agentes`.)

Depois, peça em linguagem natural ("confere se o que roda nas VPS é o que o CI aprovou") ou use `/deploy-receipt:recibo-deploy`. Dentro do Claude Code, quem explica o relatório é o próprio Claude, então não precisa de chave de API.

**Codex:** abra o Codex na pasta deste repositório. A skill em `.agents/skills/recibo-deploy` é carregada automaticamente.

**Só o programa:** `pip install "git+https://github.com/ptkthg/deploy-receipt"`

## Testar em 2 minutos

Você precisa de Docker com Compose. Tudo roda no seu computador: um registro de imagens, um "GitHub Actions" de mentira e três "servidores".

```bash
pip install -e ".[ai]"
bash demo/run-demo.sh            # com explicação da IA: bash demo/run-demo.sh --explain
```

O que acontece na demonstração:

1. O "pipeline" monta a caixa **A**, analisa e aprova.
2. Os três servidores sobem a caixa A.
3. Alguém publica uma caixa **B** com o **mesmo nome**. O pipeline continua verde.
4. O servidor 3 reinicia e pega a B; no servidor 2, alguém monta uma caixa na mão.
5. O agente aponta: servidor 1 ✅, servidor 2 ⚠️, servidor 3 ❌.

Para a explicação da IA, faça login com `ant auth login` (ou defina `ANTHROPIC_API_KEY`).

Para desligar tudo: `docker compose -f demo/docker-compose.yml down -v`.

---

## Detalhes técnicos

### Como funciona

```
CI (build-approve.yml)                               Servidores (Docker Compose)
  build → push → Trivy → atestado de procedência       receipt-collect ← SSH somente leitura
        │                                                   │
        ▼                                                   ▼
   approval.json ─────────► verificador (código puro) ◄── o que está rodando
                                     │
                                     ▼
                         report.json + report.md ──► explicação (Claude, opcional)
                                     │
                                     └─► código de saída / resumo no GitHub Actions
```

| Arquivo | Papel |
|---|---|
| `deploy_receipt/verifier.py` | regras dos três estados, sem acesso a rede ou disco |
| `deploy_receipt/approvals.py` | gera e lê o `approval.json`; exige que o scan do Trivy seja do digest aprovado; confere o atestado com `gh attestation verify` |
| `deploy_receipt/collector.py` | lê o inventário e acessa os servidores por SSH, recusando servidor desconhecido |
| `deploy_receipt/report.py` | relatório JSON (com hash do conteúdo) e Markdown |
| `deploy_receipt/explainer.py` | explicação em PT-BR com `claude-opus-5-5`, com fallback do lado do servidor |
| `scripts/receipt-collect` | coletor instalado em cada servidor, que devolve só 4 campos e nenhuma variável de ambiente |

### Uso

```bash
# no CI, depois de publicar a imagem (o trivy.json precisa ser do digest)
deploy-receipt approve --service web --image ghcr.io/org/app:1.0 \
  --digest sha256:... --scan-report trivy.json --fail-severity CRITICAL,HIGH \
  --attestation-repo org/repo \
  --signer-workflow org/repo/.github/workflows/build-approve.yml --source-ref refs/heads/main \
  --out approvals/web.json

# depois do deploy (o atestado é conferido de novo; o JSON não é tratado como prova)
deploy-receipt verify --approvals approvals/ --hosts hosts.yaml \
  --require-attestation --attestation-repo org/repo \
  --signer-workflow org/repo/.github/workflows/build-approve.yml --source-ref refs/heads/main \
  --explain --out out/
```

`hosts.yaml`:

```yaml
defaults:
  user: receipt
  key: ~/.ssh/receipt          # chave dedicada
  known_hosts: ./known_hosts   # obrigatório: servidor desconhecido é recusado
  project: app                 # nome do projeto compose
hosts:
  - {name: vps1, host: 203.0.113.10}
  - {name: vps2, host: 203.0.113.11, port: 2222, services: [web]}  # services é opcional
```

Sem `services`, cada servidor precisa rodar **todos** os serviços aprovados.

**Códigos de saída:** `0` tudo verificado · `10` divergente · `11` sem evidência · `3` erro · `4` aprovação reprovada · `2` erro de uso.

### Instalar o coletor num servidor

```bash
sudo install -m 755 scripts/receipt-collect /usr/local/bin/receipt-collect
sudo adduser --disabled-password receipt && sudo usermod -aG docker receipt
# em ~receipt/.ssh/authorized_keys:
command="/usr/local/bin/receipt-collect",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... deploy-receipt
```

> Estar no grupo `docker` equivale a ter acesso de administrador. Por isso a chave fica presa ao `receipt-collect`: mesmo que vaze, ela só consegue rodar a consulta. Veja o [modelo de ameaças](docs/threat-model.md).

### Limites desta versão

- O `approval.json` ainda não é assinado. A proteção vem da validação do run de origem no `verify.yml` e da reconferência do atestado. O próximo passo é assinar com Sigstore.
- A demonstração não tem GitHub, então roda sem atestado. O scan é um arquivo de exemplo preenchido com o digest real; use `TRIVY=1` para um scan de verdade.
- Só olha containers do projeto compose informado.
- Em produção, prefira um proxy do socket do Docker que só permita consultas, em vez do grupo `docker`.

### Desenvolvimento

```bash
pip install -e ".[ai,dev]"
ruff check . && pytest -q
```

Para Kubernetes, o Kyverno já consegue [exigir evidência de scan](https://kyverno.io/policies/other/require-vulnerability-scan/require-vulnerability-scan/) na entrada do cluster. Este projeto leva a mesma pergunta para depois do deploy, em servidores com Docker Compose.

Faz parte da coleção [ptkthg/agentes](https://github.com/ptkthg/agentes).
