# EasyUFDR

Abre extrações de celular no formato UFDR (Cellebrite), confere a integridade do material e aponta inconsistências de data em relação à apreensão.

Roda no Windows, sem instalação e sem internet. Foi feito para advogados, estagiários e assistentes técnicos que precisam auditar a prova digital sem usar linha de comando.

- [O que faz](#o-que-faz)
- [Como usar](#como-usar)
- [Verificações automáticas](#verificações-automáticas)
- [Como ler o resultado](#como-ler-o-resultado)
- [Exportação](#exportação)
- [Privacidade e limites](#privacidade-e-limites)
- [Glossário](#glossário)
- [Dúvidas frequentes](#dúvidas-frequentes)
- [Área técnica](#área-técnica)

## O que faz

Quando um celular é apreendido, a perícia costuma extrair os dados com a Cellebrite e juntar aos autos um arquivo `.ufdr`, às vezes dividido em várias partes (`.zip`, `.z01`, `.z02`...). Esse arquivo é grande, difícil de abrir e inviável de auditar manualmente.

O EasyUFDR lê o pacote inteiro e:

- compara as datas de todos os arquivos com a data e hora do Auto de Apreensão;
- executa cinco verificações de consistência e classifica cada alerta por gravidade;
- calcula e confere os códigos SHA-256 do material;
- gera um resumo para petição ou quesitos, já com os hashes.

O arquivo original não é alterado, e nada sai do computador.

## Como usar

O programa é portátil: não exige instalador nem permissão de administrador.

### 1. Abrir o programa

1. Baixe o pacote `UFDRAnalyzer-win-x64.zip` na página de [Releases](https://github.com/vmenezesdev/easy-ufdr/releases/latest) (ou use o arquivo gerado em `dist/`).
2. Clique com o botão direito e escolha **Extrair tudo...**.
3. Na pasta `UFDRAnalyzer`, abra `ufdr_app.exe`.

Se o Windows exibir o aviso "O Windows protegeu o computador", clique em **Mais informações** e depois em **Executar assim mesmo**. O aviso aparece porque o executável ainda não tem assinatura digital.

### 2. Carregar a extração

Arraste o arquivo para a tela inicial ou clique em **Selecionar arquivos**. Formatos aceitos:

- `.ufdr` ou `.zip`, inclusive com ZIPs aninhados;
- volumes divididos (`.z01`, `.z02`...) junto com o `.zip` ou `.ufdr` principal. Selecione todos de uma vez;
- `report.xml` já extraído;
- arquivo de conferência `.sha256`, `.sha256sum` ou `.txt`, se a perícia tiver fornecido. É opcional;
- caso já analisado (`.ufdr.db`), que abre sem reprocessar.

### 3. Informar a data da apreensão

Digite a data e hora do Auto de Apreensão (por exemplo, `15/06/2025 14:30`) ou use o calendário.

- **Fuso horário:** o padrão é `UTC-3` (Brasília). Se a apreensão ocorreu em outro fuso, como Amazonas (`UTC-4`) ou Acre (`UTC-5`), ajuste no botão **Fuso** ou em **Dados do caso e opções periciais**.
- **Identificação (opcional):** em **Dados do caso e opções periciais**, preencha cliente/parte e número do processo para que apareçam no relatório.
- **Histórico completo (opcional):** por padrão, o programa indexa só o que aconteceu a partir da apreensão e as anomalias temporais, o que deixa a análise mais rápida. Marque esta opção se precisar também dos registros anteriores.

### 4. Clicar em "Verificar inconsistências"

A barra de progresso mostra a velocidade de leitura, e a análise pode ser cancelada a qualquer momento. Ao final, o programa abre a tela de **Triagem**.

## Verificações automáticas

As cinco verificações apoiam a auditoria da cadeia de custódia (CPP, arts. 158-A a 158-F).

| # | Verificação | O que procura | Por que importa |
| :-: | :--- | :--- | :--- |
| 1 | **Inversão temporal (`M < C`)** | Arquivos com data de modificação anterior à de criação. | Em condições normais isso não ocorre. Pode indicar alteração no relógio do aparelho, cópia ou restauração atípica, ou falha de preservação. É candidato a quesito. |
| 2 | **Alterações pós-apreensão** | Arquivos modificados no momento da apreensão ou depois. | Sugere que o aparelho ficou ligado sem isolamento de rede (modo avião ou bolsa de Faraday), recebeu sincronizações ou sofreu interação após ser recolhido. |
| 3 | **Bancos críticos** | Atividade pós-apreensão em 30 bancos de dados de Android e iOS, como WhatsApp, Telegram, SMS/iMessage, chamadas, contatos, navegador, redes Wi-Fi, localização, Apple Notes e KnowledgeC. | Separa a atividade rotineira do sistema de alterações nos aplicativos que costumam concentrar a prova. |
| 4 | **Integridade (SHA-256)** | Calcula o hash do pacote, do `report.xml` e do resultado; confere com o `.sha256` informado e verifica o selo interno `UFDIntegrity`. | Confirma que o arquivo analisado é idêntico ao entregue nos autos. Qualquer divergência gera alerta grave. |
| 5 | **Formalidades do relatório** | Se o relatório identifica o examinador (campo preenchido e diferente de `N/A`) e se houve varredura de malware. | Omissões formais indicam fragilidade na documentação da extração. |

## Como ler o resultado

O relatório tem dois modos, selecionáveis no topo da tela.

### Triagem

Visão rápida para a advocacia.

- **Veredito:**
  - 🟢 **Sem alertas:** as cinco verificações passaram para a data informada.
  - 🟡 **Alerta formal:** sem anomalias de data, mas com omissões nos metadados do relatório.
  - 🟠 **Atenção · Alta:** alterações pós-apreensão ou alertas de integridade que merecem revisão.
  - 🔴 **Inconsistência crítica:** inversão temporal (`M < C`) ou divergência de SHA-256.
- **Cartões de resumo:** contagem de inversões, arquivos pós-apreensão, bancos críticos e artefatos decodificados. Cada número leva à lista filtrada.
- **Explicação de cada achado:** título em português, relevância jurídica, exemplos com datas já no horário local e o que perguntar ao assistente técnico.
- **Botão Integridade:** abre o painel com os códigos SHA-256 para copiar.

### Análise Pericial

Para revisão detalhada, em cinco abas:

1. **Inconsistências:** achados completos, com atalhos para os arquivos afetados.
2. **Artefatos:** busca por palavra-chave nos dados decodificados (conversas, SMS/MMS, chamadas, contatos, notas, localizações, histórico web, buscas, e-mails, apps instalados, redes Wi-Fi, eventos do sistema e gravações).
3. **Arquivos:** lista completa, com filtro para inversões `M < C`, pós-apreensão ou todos.
4. **Bancos do Aparelho:** os bancos críticos com atividade relevante.
5. **Imagens e Metadados:** informações das extrações, hashes das imagens forenses, dados do examinador e cadeia de custódia.

## Exportação

O botão **Exportar**, no canto superior direito, oferece:

| Opção | Uso |
| :--- | :--- |
| **Copiar resumo para petição** | Texto para colar no Word, PJe ou e-SAJ, com dados do caso, veredito, achados, exemplos e bloco de cadeia de custódia. |
| **Imprimir / Salvar PDF** | Versão para juntar aos autos ou enviar ao cliente. |
| **Relatório HTML** | Arquivo único que abre em qualquer navegador, sem o EasyUFDR e sem internet. |
| **Pacote ZIP** | `relatorio.html` + `dados.json` + `hashes.txt`. |
| **Salvar cópia do caso (`.ufdr.db`)** | Análise pronta em arquivo compacto. Quem tiver o EasyUFDR abre o caso sem precisar do `.ufdr` original. |
| **Dados técnicos (JSON)** | Para peritos e integração com outras ferramentas. |

### Atalhos

- `Ctrl + N`: nova análise
- `Ctrl + O`: abrir caso salvo (`.ufdr.db`)
- `Ctrl + H`: histórico de casos neste computador
- `Esc`: fechar o painel de integridade
- Botão de tema (canto superior direito): modo claro ou escuro

## Privacidade e limites

Extrações forenses envolvem sigilo profissional e segredo de justiça. Por isso:

1. **Execução offline.** O aplicativo não se conecta a servidores externos nem envia dados. Funciona em computador desconectado da rede.
2. **Somente leitura.** O `.ufdr`, `.zip` ou `.xml` original nunca é modificado. O resultado é gravado à parte, em um `.ufdr.db`.
3. **Análise reproduzível.** Cada análise registra o SHA-256 do pacote, o do `report.xml` e um hash determinístico do resultado. Outro perito pode repetir a análise e conferir os valores.
4. **Histórico local.** Os casos ficam em `%LOCALAPPDATA%\UFDRAnalyzer\cases\` e podem ser apagados pelo botão **Histórico**.

> [!IMPORTANT]
> O EasyUFDR é uma ferramenta de triagem. Um alerta não significa, por si só, fraude: alguns sistemas atualizam caches quando o aparelho é ligado para extração, e diferenças de fuso podem explicar datas aparentemente posteriores. Use os achados como ponto de partida para conferir o Auto de Apreensão, formular quesitos e trabalhar com o perito ou assistente técnico.

## Glossário

| Termo | Significado |
| :--- | :--- |
| **UFDR** | *Universal Forensic Extraction Device Report*. Pacote gerado pelos equipamentos da Cellebrite com os dados extraídos do celular. |
| **report.xml** | Índice dentro do `.ufdr`. Lista arquivos, datas, mensagens, chamadas e metadados da extração. |
| **Hash / SHA-256** | Código calculado a partir do conteúdo de um arquivo. Qualquer alteração, por menor que seja, produz um código completamente diferente. |
| **Checksum (`.sha256`)** | Arquivo de texto da perícia com o SHA-256 esperado. Serve para comprovar que o arquivo recebido é idêntico ao que saiu da perícia. |
| **Volumes divididos (`.z01`, `.z02`...)** | Partes de uma extração grande demais para um único arquivo. Selecione todas juntas. |
| **Data de corte (cutoff)** | Data e hora do Auto de Apreensão, usada como referência para identificar o que mudou depois. |
| **Inversão temporal (`M < C`)** | *ModifyTime < CreationTime*: a data de modificação é anterior à de criação. |
| **`.ufdr.db`** | Arquivo que o EasyUFDR gera ao analisar um caso, com tudo indexado para reabrir depois. |

## Dúvidas frequentes

<details>
<summary><strong>Recebi .z01, .z02, .z03 e .zip. Preciso juntar antes?</strong></summary>

Não. Selecione ou arraste todos de uma vez. O programa lê o conjunto diretamente, sem descompactar no disco.

</details>

<details>
<summary><strong>A extração tem 20 GB. O computador aguenta?</strong></summary>

O motor lê o arquivo em fluxo contínuo (*streaming*), com consumo de memória constante independentemente do tamanho, e as tabelas são carregadas sob demanda. O que cresce com o tamanho é o tempo de leitura.

</details>

<details>
<summary><strong>Apareceram alterações pós-apreensão com cerca de 3 horas de diferença. O que checar primeiro?</strong></summary>

O fuso horário. Autos de apreensão costumam usar horário local (por exemplo, `UTC-3`), enquanto alguns relatórios forenses registram em `UTC`. Confirme se o fuso configurado corresponde ao local da apreensão.

</details>

<details>
<summary><strong>O pacote tem mais de um <code>report.xml</code>. Qual usar?</strong></summary>

O EasyUFDR lista todos e marca como **Principal** o mais provável. Escolha o desejado antes de clicar em **Verificar inconsistências**.

</details>

<details>
<summary><strong>Posso enviar o resultado para quem não tem o EasyUFDR?</strong></summary>

Sim. Exporte como Relatório HTML, PDF ou Pacote ZIP. Abre em qualquer navegador.

</details>

## Área técnica

<details>
<summary><strong>Arquitetura, compilação e uso por linha de comando</strong></summary>

### Arquitetura

Duas camadas desacopladas, empacotadas em um bundle portátil para Windows x64:

```mermaid
flowchart TB
    subgraph UI["app/ — Interface Desktop (Flutter Windows x64 · Material 3)"]
        Intake["Tela de Triagem / Intake — Drag & drop, multi-volume e cutoff"]
        Report["Relatório — Triagem Executiva e Análise Pericial"]
        Pager["Paginação virtualizada — Janela LRU de 3 páginas (~600 itens)"]
    end

    subgraph Engine["engine/ — Motor Forense (Go · CGO_ENABLED=0)"]
        Archive["internal/archive — Leitura ZIP/UFDR/Split (.z01..zNN) O(1) RAM"]
        Parser["internal/parser — Streaming XML e 20+ modelos Cellebrite"]
        Forensics["internal/forensics — Regras temporais, 30 DBs móveis e SHA-256"]
        Export["internal/export — Exportação streaming HTML, JSON e ZIP"]
    end

    SQLite[("Caso portátil .ufdr.db (SQLite + FTS5)")]

    Intake -- "NDJSON progress (stderr)" --> Engine
    Engine -- "Escrita em lote + rename atômico" --> SQLite
    Report -- "Leitura somente-leitura" --> SQLite
    Pager --> SQLite
```

### Estrutura de diretórios

```text
EasyUFDR/
├── app/                     # Aplicativo desktop Flutter (Windows x64)
│   ├── lib/
│   │   ├── main.dart        # Shell principal, atalhos e alternância de tema
│   │   ├── state/           # AppController (orquestração UI ↔ motor ↔ SQLite)
│   │   ├── services/        # EngineRunner (NDJSON), CaseDbClient, HistoryStore
│   │   ├── ui/              # IntakeScreen, ReportScreen, ExecutiveView, DetailedView
│   │   └── utils/           # Veredito jurídico, 5 checks e gerador de texto para petição
│   └── pubspec.yaml
├── engine/                  # Motor forense CLI em Go puro (modernc.org/sqlite)
│   ├── cmd/ufdr-engine/     # Subcomandos: inspect, analyze, export, version
│   └── internal/
│       ├── archive/         # SplitReaderAt (.z01..zNN), ZIP aninhado (até 5 níveis), SHA-256
│       ├── parser/          # Streaming XML parser para report.xml (Cellebrite)
│       ├── forensics/       # Normalização de fusos, regras M<C, 30 DBs móveis, result_hash
│       ├── store/           # Schema SQLite, índices diferidos, FTS5, inconsistências
│       └── export/          # Exportação streaming HTML, JSON e ZIP (O(1) RAM)
├── scripts/
│   └── build-windows.ps1    # Testes, build e empacotamento portátil
└── dist/                    # Saída do bundle portátil (UFDRAnalyzer/ e .zip)
```

### Pré-requisitos

- Go `1.26+`
- Flutter SDK com suporte a `windows` desktop (Dart SDK `^3.10.0`)
- Visual Studio Build Tools (Desktop development with C++)
- Modo de Desenvolvedor do Windows ativado (`start ms-settings:developers`), necessário para os symlinks de plugins Flutter

### Build

```powershell
# Executa testes (Go + Flutter), compila e gera dist\UFDRAnalyzer-win-x64.zip
.\scripts\build-windows.ps1

# Sem testes
.\scripts\build-windows.ps1 -SkipTests
```

O script confere se o pacote contém `ufdr_app.exe`, `flutter_windows.dll`, `sqlite3.dll`, `data/` e `bin\ufdr-engine.exe`.

### CLI (`ufdr-engine`)

O motor pode ser usado sozinho, em scripts ou pipelines periciais:

```powershell
# Versão do motor e do schema SQLite
.\engine\ufdr-engine.exe version

# Inspeciona a entrada (JSON com candidatos XML, checksums e .ufdr.db)
.\engine\ufdr-engine.exe inspect --input "C:\Casos\extracao.ufdr"

# Análise em streaming, gerando o .ufdr.db (progresso em NDJSON no stderr)
.\engine\ufdr-engine.exe analyze `
  --input "C:\Casos\extracao.z01" `
  --input "C:\Casos\extracao.zip" `
  --cutoff "15/06/2025 14:30" `
  --tz "UTC-3" `
  --checksum "C:\Casos\extracao.sha256" `
  --client "Fulano de Tal" `
  --case "Processo 0001234-56.2025.8.26.0001" `
  --out "C:\Casos\resultado.ufdr.db"

# Exporta HTML, JSON ou ZIP (relatorio.html + dados.json + hashes.txt)
.\engine\ufdr-engine.exe export `
  --db "C:\Casos\resultado.ufdr.db" `
  --format zip `
  --out "C:\Casos\dossie_completo.zip"
```

**Códigos de saída:**

- `0`: sucesso (`ExitOK`)
- `1`: erro interno, de I/O ou SQLite (`ExitInternal`)
- `2`: argumentos inválidos (`ExitBadArgs`)
- `3`: entrada ausente, corrompida ou ambígua (`ExitBadInput`)
- `4`: cancelado pelo usuário (`ExitCancelled`)

</details>

## Licença

Distribuído sob a licença [MIT](LICENSE).
