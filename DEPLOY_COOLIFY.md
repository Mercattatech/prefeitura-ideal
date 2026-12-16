# Deploy do BAURUTRAC 0.20.0 no Coolify (VPS Hostinger)

Este projeto foi adaptado para rodar em produção com **Docker Compose + PostgreSQL 16** no padrão nativo do **Coolify**, mantendo compatibilidade com execução local em SQLite para testes.

## Arquitetura dos containers (`docker-compose.yml`)

- **`app`**: Servidor web principal (`server.py`, porta interna `8788`) atrás do proxy reverso HTTPS (Traefik) do Coolify, com endpoint de healthcheck `GET /health` e persistência de sessões no PostgreSQL (`user_sessions`).
- **`capture`**: Receptor TCP passivo GT06/J16 (`capture.py`, porta `8791`), gravando diretamente na tabela `capture` do PostgreSQL.
- **`postgres`**: Banco PostgreSQL 16 Alpine com volume persistente `postgres_data` e sem exposição pública de porta.

---

## Passo a passo para subir na VPS da Hostinger com Coolify

### 1. Publicar o repositório no Git (GitHub / GitLab / Gitea)
Suba todos os arquivos da raiz deste diretório para um repositório Git (privado ou público).

### 2. Criar o recurso no Coolify
1. No painel do Coolify, acesse seu **Project** > **Environment** > **+ New Resource**.
2. Escolha **Private Repository** (ou **Public Repository**) conectado ao seu Git.
3. Em **Build Pack**, selecione **Docker Compose**.
4. Deixe o caminho do arquivo como `docker-compose.yml` (na raiz).
5. O Coolify vai detectar automaticamente os serviços `app`, `capture` e `postgres`, além das variáveis `SERVICE_FQDN_APP_8788`, `SERVICE_USER_POSTGRES` e `SERVICE_PASSWORD_POSTGRES`.

### 3. Configurar o domínio (HTTPS automático)
1. Nas configurações do serviço **`app`** dentro do recurso no Coolify, informe o domínio desejado em **Domains** (ex.: `https://frotas.seudominio.com.br`).
2. Garanta que o registro DNS (`A`) do domínio/subdomínio aponte para o IP público da sua VPS na Hostinger.
3. O Coolify configurará o certificado SSL/TLS (Let's Encrypt) automaticamente via Traefik.

### 4. Configurar variáveis de ambiente (Environment Variables)
No Coolify, as credenciais do Postgres (`SERVICE_USER_POSTGRES` e `SERVICE_PASSWORD_POSTGRES`) e o domínio (`SERVICE_FQDN_APP_8788`) são preenchidos automaticamente.

Opcionalmente, configure antes do primeiro deploy:
- `BAURUTRAC_ADMIN_USER`: usuário administrador inicial (ex.: `admin`)
- `BAURUTRAC_ADMIN_PASSWORD`: senha inicial (mínimo de **10 caracteres**)
- `BAURUTRAC_ALLOW_REMOTE_SETUP`: deixe `1` para permitir criar o primeiro administrador pela tela web caso não informe as variáveis acima (após criar, você pode mudar para `0` se desejar).
- `BAURUTRAC_ALLOWED_HOSTS`: deixe vazio para usar o domínio do Coolify automaticamente, ou informe domínios extras separados por vírgula.

### 5. Deploy e primeiro acesso
1. Clique em **Deploy**.
2. Acompanhe os logs até `postgres` ficar saudável (`healthy`) e `app` exibir:
   `BAURUTRAC 0.20.0 - Banco: PostgreSQL (DATABASE_URL)`
3. Acesse seu domínio `https://frotas.seudominio.com.br`.
   - Se não configurou `BAURUTRAC_ADMIN_USER`/`BAURUTRAC_ADMIN_PASSWORD`, a tela inicial pedirá para **Criar administrador inicial**.

---

## Firewall da VPS Hostinger (rastreadores TCP)

- O painel web (`app`) usa apenas as portas `80`/`443` já gerenciadas pelo Coolify/Traefik.
- Se você for enviar conexões TCP de rastreadores para o serviço **`capture`**, libere a porta TCP **`8791`** no firewall da Hostinger (hPanel > VPS > Firewall) e no `ufw` da VPS (se ativo). Se ainda não for usar captura TCP externa, mantenha a porta `8791` fechada no firewall.

---

## Backup do PostgreSQL no Coolify

No Coolify, entre no recurso > serviço `postgres` (ou seção **Scheduled Backups** quando usar banco gerenciado / volume):
- O volume `postgres_data` guarda todos os dados em `/var/lib/postgresql/data`.
- Recomenda-se configurar backups automáticos periódicos (`pg_dump`) ou snapshots da VPS na Hostinger.

---

## Migrar dados de um banco SQLite antigo (`baurutrac.sqlite3`)

Caso já possua dados em SQLite da versão portátil e queira importá-los para o PostgreSQL:

```bash
export DATABASE_URL="postgresql://USUARIO:SENHA@HOST:5432/baurutrac"
python3 migrate_sqlite_to_pg.py caminho/para/baurutrac.sqlite3 \
  --capture-db caminho/para/capture_0140.sqlite3 \
  --lab-db caminho/para/vehicle_lab_0148.sqlite3
```

---

## Teste local com Docker Compose

Para testar localmente simulando o stack completo:

```bash
cp .env.example .env
docker compose -f docker-compose.yml -f docker-compose.local.yml up --build
```

Acesse `http://127.0.0.1:8788`.
