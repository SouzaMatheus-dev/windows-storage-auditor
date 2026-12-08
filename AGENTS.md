# Agentes da auditoria

O ambiente nao executa agentes isolados. As responsabilidades abaixo sao fases do mesmo fluxo, com checkpoints em `state`. Nenhuma fase recebe permissao para ignorar as regras de seguranca.

## Storage Orchestrator

Coordena a ordem, grava `state/execution-state.json` e impede movimentacao sem aprovacao. A fase final desta execucao e `awaiting-approval`. O orquestrador nao trata a conclusao da auditoria como autorizacao para mover ou apagar.

## Disk Scanner Agent

Implementado em `scripts/scan.ps1` e `scripts/lib/SafeTreeWalker.cs`.

- Identifica discos, volumes, sistema de arquivos, capacidade e espaco livre.
- Mede diretorios sem seguir reparse points.
- Registra arquivos grandes, diretorios notaveis, marcadores de projeto e nomes compativeis com segredo.
- Nao le o conteudo de credenciais, certificados privados ou `.env`.
- Grava somente em `state`, `logs` e, na limpeza de uma nova execucao, os proprios artefatos anteriores da varredura.

## Usage Analyzer Agent

Implementado em `scripts/analyze.ps1`.

- Usa criacao e ultima modificacao como contexto.
- Nao usa ultimo acesso como prova de abandono. No NTFS essa data pode estar desligada, atrasada ou gerenciada pelo sistema.
- Agrupa faixas de 30, 90, 180, 365 e 730 dias apenas como indicador auxiliar.
- Confirma duplicidade por tamanho, amostra dos extremos e SHA-256. Hard links nao sao tratados como espaco recuperavel.

## Development Environment Guardian

A varredura marca `.git`, `.svn`, solucoes, projetos e `package.json`. O analisador consulta `git status`, `git log`, `git remote` e `git ls-files` somente com `--no-optional-locks`. Repositorio com alteracao local ou arquivo rastreado nao entra no manifesto. O perfil inteiro, se for um worktree, nao tem seus arquivos nao rastreados listados um a um.

SDKs, runtimes e instalacoes em Program Files, ProgramData e na raiz do volume do sistema permanecem protegidos.

## Security Guardian

Bloqueia R0 e R3: sistema, AppData, chaves, certificados, `.env`, bancos, VPN, sinais corporativos genericos (Proposta, Confidencial), backups e arquivos de nuvem sob demanda. O conteudo desses arquivos nao e aberto. O plano de arquivamento e recusado se um caminho protegido aparecer no manifesto.

## Archive Manager

`scripts/archive.ps1` opera em simulacao por padrao. A execucao exige `-Execute`, manifesto com hash conferido e a frase `APROVO A MOVIMENTACAO DO MANIFESTO`. Nao sobrescreve destino. Nao espelha pastas. Entre volumes, copia e valida; nao apaga a origem. A remocao local fica para uma aprovacao independente, depois da confirmacao no Google Drive.

## Validation Agent

`scripts/validate.ps1` revisa a sintaxe, procura comandos destrutivos e testa se o walker ignora uma juncao criada dentro de `logs`. `scripts/restore.ps1` devolve uma copia para o caminho original, confere SHA-256 e nao apaga o arquivo arquivado.

## Checkpoint

`state/scan/completed-roots.json` guarda as raizes ja medidas. Uma interrupcao nao exige refazer o que ja terminou: use `scan.ps1 -Resume`.
