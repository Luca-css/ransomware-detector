# ransomware-detector

Monitor comportamental em tempo real que identifica indícios de ransomware no sistema de arquivos do Windows.

![CI](https://github.com/Luca-css/ransomware-detector/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-00d4ff)

## Visão geral

`ransomware_detector.py` observa pastas de usuário com a biblioteca [`watchdog`](https://pypi.org/project/watchdog/) e, em paralelo, consulta periodicamente os processos em execução e o log *Application* do Windows. Quando um comportamento típico de ransomware é observado, emite um alerta no console. Ao encerrar com `Ctrl+C`, grava relatórios HTML e JSON com todos os alertas.

## Funcionalidades

| Detector | Indicador | Regra | Severidade |
|---|---|---|---|
| Taxa de modificação | Criação, modificação ou exclusão de arquivos | ≥ 50 eventos em janela deslizante de 60 s | Critical |
| Extensão de ransomware | Arquivo criado com extensão conhecida | Lista com 42 extensões (`.locked`, `.wncry`, `.ryuk`, `.conti`, `.lockbit`…), sem diferenciar maiúsculas | Critical |
| Renomeação para extensão de ransomware | Evento de renomeação/movimentação | Extensão de destino na lista | Critical |
| Renomeação em massa | Renomeações no mesmo diretório | > 30 em 60 s | High |
| Nota de resgate | Nome de arquivo criado | 18 padrões (`how_to_decrypt`, `!readme!`, `recover_files`…) | Critical |
| Exclusão de shadow copies | Linha de comando dos processos (a cada 15 s) | `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit ... recoveryenabled no`, `wbadmin delete catalog`… | Critical |
| Erros de VSS | Eventos 8193, 8194 e 513 no log *Application* | Qualquer ocorrência retornada pela consulta | High |

Alertas repetidos (mesmo tipo e início do detalhe) são suprimidos por 30 s.

## Como funciona

- **`RansomwareEventHandler`** recebe os eventos do `watchdog` e aplica as regras de extensão, nota de resgate, taxa e renomeação em massa. As regras usam funções puras (`is_ransomware_extension`, `is_ransom_note`) e um `FileRateTracker` com janela deslizante.
- **`ShadowCopyMonitor`** é uma *thread* que, a cada 15 s, lista processos via `Get-CimInstance Win32_Process` e procura padrões de destruição de backups (`match_shadow_copy_command`), além de consultar eventos de VSS.
- **`AlertManager`** centraliza os alertas (thread-safe), aplica o *cooldown* e registra no console.

Pastas monitoradas por padrão (definidas em `MONITOR_PATHS`): `Documents`, `Desktop` e `Downloads` do usuário atual e `C:\Users\Public\Documents`. Pastas inexistentes são ignoradas.

**Limitações conhecidas**

- A verificação de processos é por *polling*; comandos de execução muito curta podem não ser capturados entre duas consultas.
- A busca por comandos é feita por substring exata (por exemplo, `vssadmin.exe delete shadows` com `.exe` não corresponde ao padrão `vssadmin delete shadows`).
- A consulta de eventos de VSS não filtra por data, então eventos antigos no log também geram alerta (respeitando o *cooldown*).
- Algumas extensões (`.enc`, `.abc`, `.xyz`) e padrões de nome (`payment`, `bitcoin`) podem gerar falsos positivos.

## Requisitos

- Python 3.10 ou superior
- Windows 10 / Server 2016 ou superior, com PowerShell 5.1+
- Dependência: `watchdog`
- Execução como Administrador recomendada (visibilidade da linha de comando de todos os processos)

## Instalação e uso

```powershell
git clone https://github.com/Luca-css/ransomware-detector.git
cd ransomware-detector
pip install -r requirements.txt

# Inicia o monitoramento; Ctrl+C encerra e gera os relatórios
python ransomware_detector.py
```

Os relatórios são salvos na pasta do script como `ransomware_alerts_AAAAMMDD_HHMMSS.json` e `.html`. O processo termina com código `0` se nenhum alerta foi gerado e `1` caso contrário.

## Exemplo de saída

```text
============================================================
  RANSOMWARE BEHAVIORAL DETECTOR v1.0 — TrustIT
  Host: WS-FIN-07
  Monitoring 4 path(s)
  Press Ctrl+C to stop and generate report
============================================================
2026-04-24 10:30:01,102 [INFO] [ShadowCopyMonitor] Started
2026-04-24 10:30:01,215 [INFO] [*] Monitoring: C:\Users\ana\Documents
2026-04-24 10:30:01,231 [INFO] [*] Monitoring: C:\Users\ana\Desktop
2026-04-24 10:30:01,240 [INFO] [*] Monitoring: C:\Users\ana\Downloads
2026-04-24 10:30:01,252 [INFO] [*] Monitoring: C:\Users\Public\Documents
2026-04-24 10:30:01,253 [INFO] [+] Monitoring active. Thresholds: 50 files/min | Extensions: 42 tracked
2026-04-24 10:31:44,019 [WARNING] [Critical] Ransomware Extension Detected: File created with ransomware extension '.locked': C:\Users\ana\Documents\relatorio.pdf.locked (3 similar in window)
2026-04-24 10:31:44,530 [WARNING] [Critical] High File Modification Rate: File modification rate 50/min exceeds threshold (50/min). Possible mass encryption.
2026-04-24 10:31:46,871 [WARNING] [Critical] Ransom Note Created: Ransom note pattern detected in filename: HOW_TO_DECRYPT.txt at C:\Users\ana\Documents
```

Exemplo de alerta no JSON:

```json
{
  "timestamp": "2026-04-24T10:31:44.019113",
  "type": "Ransomware Extension Detected",
  "severity": "Critical",
  "detail": "File created with ransomware extension '.locked': C:\\Users\\ana\\Documents\\relatorio.pdf.locked (3 similar in window)",
  "file": "C:\\Users\\ana\\Documents\\relatorio.pdf.locked",
  "extension": ".locked",
  "count_in_window": 3
}
```

## Testes

Os testes usam eventos de arquivo simulados, relógio controlado e PowerShell simulado, então rodam em Linux ou Windows.

```bash
pip install -r requirements.txt pytest ruff
pytest
ruff check . && ruff format --check .
```

## Estrutura do projeto

```text
ransomware-detector/
├── ransomware_detector.py          # regras, monitores, relatórios e CLI
├── tests/
│   └── test_ransomware_detector.py
├── .github/workflows/ci.yml        # lint + testes (Python 3.11 e 3.12)
├── requirements.txt
├── pyproject.toml
├── LICENSE
└── README.md
```

## Aviso legal

Ferramenta de uso defensivo e educacional; não substitui uma solução de EDR/antivírus. Execute apenas em sistemas que você administra ou para os quais possui autorização expressa. Ao receber alertas críticos, siga o plano de resposta a incidentes da sua organização (isolar o host, preservar evidências e acionar a equipe responsável).

## Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE).
