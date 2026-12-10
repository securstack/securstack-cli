# AGENTS.md

Instrucoes para agentes trabalhando no `securstack-cli`.

## Papel do repositorio

`securstack-cli` e o cliente local do SecurStack para scans de seguranca em repositorios locais, automacoes de CI e integracoes com plugins de IDE.

## Regras de escopo

- O motor principal de analise deve permanecer na API do SecurStack.
- O CLI deve preparar o workspace local, aplicar ignores, autenticar com API key e chamar a API existente.
- Contratos compartilhados devem ser definidos em `securstack-core` quando forem usados por mais de um repositorio.
- Nao copie logica de runtime de `securstack-api`, `securstack-workers` ou dos plugins de IDE.
- Nao versione API keys, tokens, dumps de repositorios ou payloads sensiveis.

## Padroes esperados

- Comandos devem ser idempotentes sempre que possivel.
- Saidas para integracoes devem suportar JSON e, quando aplicavel, SARIF.
- O CLI deve respeitar `.gitignore` e `.securstackignore`.
- Erros devem ser acionaveis e apropriados para uso interativo e CI.

## Publicacao no Chocolatey

- O pacote `securstack` deve conter `tools/securstack.exe`, o mesmo binario
  Windows x64 do GitHub Release, com SHA-256 igual ao `manifest.json`.
- Inclua `tools/LICENSE.txt` com os termos publicados do SecurStack e
  `tools/VERIFICATION.txt` com URL oficial e SHA-256 do binario. O workflow
  deve falhar antes do `choco push` se algum arquivo faltar ou divergir.
- Nao restaure o `chocolateyInstall.ps1` que baixa o executavel na instalacao:
  esse download excedeu o tempo de verificacao do Chocolatey no release 0.3.0.
- Use icone publico PNG ou SVG no nuspec. Nao use `.ico`.
- Em caso de falha de moderacao, leia o comentario e o log, corrija o pacote e
  reenvie a mesma versao enquanto ela estiver em revisao. Confirme validacao,
  teste de instalacao e aprovacao; sucesso do `choco push` sozinho nao basta.
- Consulte `../securstack-infra/docs/cli-binary-distribution.md` antes de
  publicar ou alterar o empacotamento.
