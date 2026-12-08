# Windows Storage Auditor

Auditoria de armazenamento para estacoes de desenvolvimento Windows. A execucao inicial e somente leitura. Nada e movido, compactado ou apagado sem um manifesto aprovado e um parametro explicito.

## O que faz

- Inventaria discos, volumes, perfis, nuvem, Docker e WSL.
- Mede diretorios sem seguir junction, symbolic link ou outro reparse point.
- Classifica candidatos em R0 a R5 e separa tamanho logico, ocupacao e espaco realmente recuperavel.
- Gera relatorios e manifestos locais.
- Recusa movimentacao e restauracao sem aprovacao explicita no manifesto.

## Funcionamento

A varredura e a classificacao nao movem arquivos. O arquivamento so copia ou move quando o comando leva `-Execute` e o manifesto traz a frase `APROVO A MOVIMENTACAO DO MANIFESTO`. Sem essa frase, a execucao para.

![Fluxo da auditoria: validar, varrer, classificar, gravar relatorios e arquivar somente com a frase e -Execute](docs/funcionamento.svg)

O diagrama interativo esta em [funcionamento.html](.archify/workflow-funcionamento-20261208-104800/funcionamento.html).

## Uso

```powershell
powershell.exe -NoProfile -File .\scripts\validate.ps1 -SelfTest
powershell.exe -NoProfile -File .\scripts\scan.ps1
powershell.exe -NoProfile -File .\scripts\analyze.ps1
```

Para continuar uma varredura interrompida:

```powershell
powershell.exe -NoProfile -File .\scripts\scan.ps1 -Resume
```

`archive.ps1` e `restore.ps1` simulam por padrao. `-Execute` sem a frase de aprovacao no manifesto termina com erro e nao altera arquivos.

## Classificacao

| Nivel | Significado | Acao |
| --- | --- | --- |
| R0 | Sistema, segredo, banco ou area protegida | Preservar |
| R1 | Pessoal, sem dependencia identificada | Arquivar somente com manifesto aprovado |
| R2 | Antigo, com possivel uso futuro | Revisao humana |
| R3 | Projeto, dado corporativo ou infraestrutura | Preservar |
| R4 | Cache ou artefato regeneravel | Limpeza oficial, com aprovacao |
| R5 | Evidencia insuficiente | Preservar |

A data de ultimo acesso do NTFS nao e usada como prova de abandono.

## Aprovacao

A conclusao da auditoria nao autoriza movimentacao. O manifesto so e executado quando `approval.status` e `approved`, a frase e exatamente `APROVO A MOVIMENTACAO DO MANIFESTO` e o hash do conjunto permanece igual. A remocao da copia local, depois de um upload externo, exige outra aprovacao.

## O que este repositorio nao versiona

Relatorios, logs, manifestos e o estado da varredura sao gerados na maquina local. Listas de caminhos de certificado, chave e `.env` nao devem ser publicadas.
