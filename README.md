# domain-whois-exporter

Exporter estilo *blackbox* que consulta WHOIS começando por `whois.iana.org` (descoberta do servidor autoritativo do TLD) e, em seguida, consulta o domínio no servidor correto, expondo métricas Prometheus:

- `domain_expiry_days{domain, whois_server}`
- `domain_probe_duration_seconds{domain, whois_server}`
- `domain_probe_success{domain, whois_server}`

Suporta dois modos de uso:

1. **/probe?target=exemplo.com** — modo *blackbox* (um domínio por scrape);
2. **Lista contínua** via `DOMAINS=exemplo.com,exemplo.org` — modo *pull* contínuo que atualiza periodicamente e expõe tudo em `/metrics`.

> ✅ **.br/.com.br**: inclui *hints* para `whois.registro.br`/`whois.nic.br` e *parsers* dos formatos de data do Registro.br (ex.: `expires: 20340424`).

---

## Sumário

- [Instalação rápida](#instalação-rápida)
- [Variáveis/flags de configuração](#variáveisflags-de-configuração)
- [Endpoints](#endpoints)
- [Métricas](#métricas)
- [Execução local (Docker)](#execução-local-docker)
- [Helm Chart](#helm-chart)
- [Scrape estilo blackbox (Prometheus)](#scrape-estilo-blackbox-prometheus)
- [Publicar imagem no Docker Hub](#publicar-imagem-no-docker-hub)
  - [Fluxo simples (amd64)](#fluxo-simples-amd64)
  - [Fluxo multi-arquitetura com Buildx](#fluxo-multi-arquitetura-com-buildx)
  - [CI opcional com GitHub Actions](#ci-opcional-com-github-actions)
- [Boas práticas / limites](#boas-práticas--limites)
- [Licença](#licença)

---

## Instalação rápida

```bash
# Clonar e compilar localmente
go mod tidy
go build -o domain-whois-exporter .

# Rodar (modo contínuo com lista de domínios)
DOMAINS="example.com,example.org" \
WHOIS_TIMEOUT_SECONDS=10 \
./domain-whois-exporter
