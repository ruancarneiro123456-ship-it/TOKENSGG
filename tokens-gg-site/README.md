# TOKENS.GG: site com login do Discord

O site fica em `public/index.html` e o servidor (`server.js`) faz o login com o Discord.
Não precisa instalar pacotes. Requer Node 20.6 ou mais novo.

## 1. Criar o aplicativo no Discord

1. Abra https://discord.com/developers/applications e clique em **New Application** (nome: TOKENS.GG).
2. Em **OAuth2**, copie o **Client ID** e o **Client Secret**.
3. Em **OAuth2 > Redirects**, adicione:
   - `http://localhost:3000/auth/discord/callback` (para testar no seu computador)
   - `https://SEU-DOMINIO/auth/discord/callback` (quando publicar)

## 2. Configurar e rodar

```
cp .env.example .env      # preencha os campos
npm start                 # abre em http://localhost:3000
```

Ao clicar em "Entrar com Discord", a pessoa autoriza no Discord e volta ao site já logada.
O site lê só o ID e o nome de usuário (escopo `identify`).

## 3. Opcional: colocar a pessoa no seu servidor

Preencha `DISCORD_BOT_TOKEN`, `DISCORD_GUILD_ID` e, se quiser dar um cargo (ex.: Verificado), `DISCORD_ROLE_ID`.

- No aplicativo, aba **Bot**: crie o bot e copie o token.
- Convide o bot ao seu servidor com as permissões **Create Instant Invite** e **Manage Roles**.
- No servidor, deixe o cargo do bot **acima** do cargo que ele vai atribuir.

Com isso o login passa a pedir também o escopo `guilds.join`, e a pessoa entra no servidor automaticamente.

## 4. Publicar

Qualquer hospedagem que rode Node serve (Render, Railway, Fly.io, VPS). Use HTTPS, defina
`NODE_ENV=production` e cadastre o endereço final como Redirect no Discord.

## O que ainda é simulado

- **Saldo, depósitos, saques, fila e adversários** continuam simulados no navegador. Para dinheiro real
  é preciso um banco de dados, carteira no servidor, gateway de PIX e matchmaking real.
- **Idade:** o Discord não confirma que a pessoa tem 18 anos. A caixa "tenho 18+" é só um aviso.
- **Chave secreta:** se o `.env` vazar, gere um novo Client Secret no portal do Discord.
