# Caderno de Contas

Organizador de finanças pessoais: Node.js (22.13+) + Express + SQLite embutido (`node:sqlite`, sem compilar nada), com **criptografia ponta a ponta no navegador** (AES-256-GCM, X25519, PBKDF2).

## Como rodar

```bash
npm install
npm start
```

Abra http://localhost:3000, crie uma conta e comece a lançar receitas e despesas.
(Em desenvolvimento, `npm run dev` reinicia o servidor ao salvar arquivos.)

## Como a criptografia funciona (v3 — E2EE no navegador)

Tudo que é secreto é derivado, cifrado e decifrado **no navegador** (`public/e2ee.js`, WebCrypto). O servidor guarda e entrega blobs.

- Senha → `PBKDF2-SHA256` (600 000 iterações, `salt` do usuário) → HKDF → **duas chaves independentes**: a **KEK**, que abre a chave mestra do usuário (`users.wrapped_key`), e a **authKey**, a única coisa de "senha" que o servidor recebe. O banco guarda só `HMAC(pepper, authKey)`. **A senha nunca sai do navegador.**
- Cada usuário tem um par X25519: chave **pública** em claro (`users.public_key`); **privada** cifrada com a chave mestra (`wrapped_private_key`).
- Cada caderno tem uma DEK aleatória, **gerada no navegador** e selada (X25519 + HKDF + AES-GCM) para a chave pública de cada membro (`notebook_members.wrapped_dek`). Nome do caderno e `data` de lançamentos/regras são cifrados com a DEK (AES-256-GCM, IV novo por registro).
- **Remover um membro rotaciona a DEK**: o navegador do dono gera a nova DEK, re-cifra o caderno inteiro e sela a nova DEK só para quem fica; o servidor confere a completude e aplica tudo numa transação (`POST /api/notebooks/:id/remove-member`). `notebooks.key_version` sobe a cada rotação e o servidor recusa escritas feitas com versão velha (um cliente defasado nunca grava dado ilegível).
- As chaves vivem só na memória da aba. Recarregar a página ou sair apaga tudo: é preciso digitar a senha de novo.
- O servidor **não valida o conteúdo** dos lançamentos (valor, categoria): só o formato do blob e a `date`. A validação de negócio é do cliente.
- **Recorrências são geradas no navegador** (`public/recurrence.js`), pois só ele tem a DEK. O servidor aplica o lote de forma idempotente (`generated_thru` esperado): se dois membros abrirem o mesmo mês ao mesmo tempo, o segundo lote é ignorado, sem parcelas duplicadas.
- Ficam em claro (metadados): `username`, `date` (filtro por mês), quem é membro de quê, `created_at`, tamanho dos blobs.

**Limites honestos**
- Um servidor *malicioso* ainda pode entregar um `app.js` adulterado que roube a senha: E2EE em aplicação web depende da integridade do código servido (HTTPS, CSP restritiva, e idealmente hospedagem confiável). A CSP já só permite scripts do próprio domínio.
- PBKDF2 é menos resistente a GPUs que scrypt/Argon2 (o WebCrypto não oferece estes). Mitigação: senha longa. As iterações ficam em `users.kdf_iter`, então podem subir no futuro.
- Exige contexto seguro (HTTPS ou `localhost`) e X25519 no WebCrypto: Chrome 133+, Firefox 130+, Safari 17+.
- **Sem a senha, os dados são irrecuperáveis** (não há recuperação de conta).
- Contas criadas antes do E2EE migram no **primeiro login** (`/api/login-legacy`): essa é a **última vez** que a senha chega ao servidor, que conclui a migração do esquema antigo, devolve a chave mestra e o navegador a re-embrulha com a nova KEK. Depois disso a senha nunca mais trafega. Quem quiser evitar até isso deve migrar numa instalação local.

## Banco de dados e migrações

- `migrations/` é versionado por `PRAGMA user_version` e roda numa única transação (tudo ou nada). Antes de migrar, é criado `data/financas.db.pre-v3.bak` (o número é a versão-alvo).
- `schema.sql` é o esquema consolidado (gerado: `npm run schema`).
- Bancos antigos migram sem senha; o que exige a senha (gerar o par de chaves, selar DEKs, cifrar nomes de cadernos, adotar linhas sem caderno) é concluído **no primeiro login de cada usuário**. Até lá `notebooks.name_legacy` ainda guarda o nome em claro.
- Depois que todos os membros de um caderno legado entrarem uma vez, rotacione a DEK desse caderno (a DEK antiga esteve derivável do banco): basta o dono remover e re-adicionar um membro.
- Testes: `npm test`.

## Outras proteções

Rate limit de login (por IP), cookie `HttpOnly` + `SameSite=Strict`, cabeçalho anti-CSRF, CSP restritiva,
consultas SQL parametrizadas e escape de saída (`textContent`). O servidor escuta só em 127.0.0.1.

## Para publicar na internet

Coloque atrás de HTTPS (Caddy, Nginx ou Cloudflare) e rode com `NODE_ENV=production`
(ativa cookie `Secure` e HSTS). Se usar proxy, adicione `app.set('trust proxy', 1)` no `server.js`.

## Estrutura

```
server.js          API e sessões (a sessão guarda só identidade, nunca chaves)
validators.js      validação estrita (datas por calendário, formato dos blobs)
db.js              abre o SQLite (PRAGMAs) e aplica migrations/
migrations/        001 baseline legado, 002 esquema consolidado, 003 base do E2EE
repositories/      acesso a dados: guardam e conferem blobs (users, notebooks, transactions, recurring)
public/e2ee.js     criptografia do cliente (WebCrypto) — a fonte da verdade
public/recurrence.js  planejamento de recorrências (puro)
crypto-utils.js    LEGADO: só migra contas antigas e serve a testes de interoperabilidade
schema.sql         esquema consolidado (gerado)
test/              npm test
public/            interface (HTML, CSS, JS)
```
