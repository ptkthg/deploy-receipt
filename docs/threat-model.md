# Threat model: Recibo de Deploy

## O que protegemos

A afirmação "o que roda em produção é o que o pipeline analisou e aprovou". O ativo é a **integridade da correspondência** entre o digest aprovado e o digest em execução.

## Ameaças cobertas

| Ameaça | Como aparece | Estado |
|---|---|---|
| Tag mutável republicada (A → B com `app:1.0`) | digest em execução ≠ aprovado | `divergente` |
| Build/retag local na VPS ("hotfix") | imagem sem `RepoDigests` | `sem_evidencia` (registry_digest) |
| Serviço que nunca passou pelo CI | sem `approval.json` | `sem_evidencia` (approval) |
| Imagem aprovada sem scan, ou com scan reprovado | `scan` ausente ou `passed=false` | `sem_evidencia` (scan) |
| Imagem sem procedência verificável | atestado `missing`/`failed` | `sem_evidencia` (attestation) |
| VPS que não responde ou responde lixo | falha de SSH ou de parse | `sem_evidencia` (host_collection) |
| Coletor "silencioso" (sem containers) | nenhum container do projeto | `sem_evidencia` (running_containers) |
| Serviço aprovado parado/substituído | aprovado e esperado no host, mas não roda | `sem_evidencia` (running_service) |
| Scan de outra imagem/da tag | `trivy.json` sem o digest aprovado | `approve` recusa |
| Atestado de outro workflow/branch do repo | `--signer-workflow` + `--source-ref` | `failed` → `sem_evidencia` |
| Aprovação forjada (artifact de outro run) | `verify.yml` valida path/branch/conclusão do run; `verify` reconfere o atestado | não vira `verificado` |

## Ameaças ao próprio Recibo

| Ameaça | Mitigação |
|---|---|
| Vazamento da chave SSH do Recibo vira acesso root (grupo docker) | *forced command* `receipt-collect` + `no-pty`, `no-port-forwarding`, `no-agent-forwarding`; usuário dedicado; `AllowTcpForwarding no` |
| Injeção de comando pelo nome do projeto | validação `^[a-z0-9][a-z0-9_-]*$` no cliente **e** no `receipt-collect` |
| Vazamento de segredos de `Env` dos containers | o coletor usa `--format` com só 4 campos; `Env`, `Mounts` e `Labels` completos nunca saem do host |
| MITM no SSH | `paramiko.RejectPolicy`: host fora do `known_hosts` é recusado |
| Erro de coleta vira "verificado" | todas as falhas viram `HostObservation(reachable=False)` e `sem_evidencia`; parse estrito (linha inválida é erro) |
| IA "corrige" o veredito | a IA recebe só o JSON pronto, não tem ferramentas, e a saída dela vai para uma seção separada do Markdown; o `report.json` é idêntico com ou sem IA |
| Prompt injection via campos coletados (ex.: nome de imagem malicioso) | o relatório vai dentro de `<report>` com a instrução de que é dado; mesmo que funcione, só afeta o texto explicativo, nunca o estado nem o exit code |
| Adulteração do `approval.json` | validação estrita de tipos; atestado reconferido na hora; origem do run validada. Próximo passo: assinar com Sigstore |
| Linhas "verificado" forjadas no Markdown via labels/stderr do host | escape de pipe, crase, `<>` e quebras de linha; label de serviço validado por regex |
| Action de terceiro sequestrada (tag mutável) | actions fixadas por SHA; scan em job sem permissão de escrita |

## Fora de escopo (MVP)

- Runtime/EDR: o que o container faz depois de subir.
- Kubernetes (use Kyverno/Ratify/Connaisseur na admissão).
- Imagens fora do projeto compose informado.
